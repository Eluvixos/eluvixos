package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRewriteLegacyAxonwallPaths_MigratesHostPathsPreservingGuestFwCfgNames(t *testing.T) {
	if got := rewriteLegacyAxonwallHostPath("/run/axonwall/pids/vm-100.pid"); got != "/run/eluvixos/pids/vm-100.pid" {
		t.Fatalf("pidfile rewrite = %q, want /run/eluvixos/pids/vm-100.pid", got)
	}
	if got := rewriteLegacyAxonwallHostPath("/var/lib/axonwall/telemetry-spool"); got != "/var/lib/eluvixos/telemetry-spool" {
		t.Fatalf("telemetry spool rewrite = %q, want /var/lib/eluvixos/telemetry-spool", got)
	}
	if got := rewriteLegacyAxonwallQemuArg("name=opt/org.axonwall/user-data,file=/run/axonwall/edge/user-data"); got != "name=opt/org.axonwall/user-data,file=/run/eluvixos/edge/user-data" {
		t.Fatalf("fw_cfg arg rewrite = %q", got)
	}
	if got := rewriteLegacyAxonwallQemuArg("socket,id=qmp,path=/run/axonwall/qmp/vm-100.sock,server=on,wait=off"); got != "socket,id=qmp,path=/run/eluvixos/qmp/vm-100.sock,server=on,wait=off" {
		t.Fatalf("chardev arg rewrite = %q", got)
	}
	if got := rewriteLegacyAxonwallQemuArg("unix:/run/axonwall/serial/vm-100.sock,server=on"); got != "unix:/run/eluvixos/serial/vm-100.sock,server=on" {
		t.Fatalf("unix arg rewrite = %q", got)
	}
}

func TestValidateAndNormalizeVMSpec_AcceptsLegacyAxonwallVM100AndPreservesSecurity(t *testing.T) {
	spec := CompiledVmSpec{
		VMID:       100,
		Name:       "axonwall-edge-ngfw",
		Runtime:    "libvirt",
		Autostart:  true,
		Diskless:   true,
		Binary:     "/usr/bin/qemu-system-x86_64",
		KernelPath: "/usr/lib/axonwall/edge/slot-A/axonwall-edge-sku-vm-virtio.efi",
		InitrdPath: "/run/axonwall/edge/devnodes.cpio",
		Args: []string{
			"-pidfile", "/run/axonwall/pids/vm-100.pid",
			"-kernel", "/usr/lib/axonwall/edge/slot-A/axonwall-edge-sku-vm-virtio.efi",
			"-initrd", "/run/axonwall/edge/devnodes.cpio",
			"-fw_cfg", "name=opt/org.axonwall/user-data,file=/run/axonwall/edge/user-data",
			"-fw_cfg", "name=opt/org.axonwall/meta-data,file=/run/axonwall/edge/meta-data",
		},
		FwCfg: map[string]string{
			"/run/axonwall/edge/user-data": "#cloud-config\nhostname: zeus\nwrite_files:\n  - path: /etc/axonwall/edge.yaml\n",
			"/run/axonwall/edge/meta-data": "{\"instance-id\":\"zeus\"}",
		},
	}

	got, err := validateAndNormalizeVMSpec(spec)
	if err != nil {
		t.Fatalf("validateAndNormalizeVMSpec rejected migrated 0.27.0 VM 100 spec: %v", err)
	}
	if got.KernelPath != "/usr/lib/eluvixos/edge/slot-A/axonwall-edge-sku-vm-virtio.efi" {
		t.Fatalf("KernelPath = %q", got.KernelPath)
	}
	// Guest cloud-init payload must NOT have its internal /etc/axonwall/ rewritten.
	ud, ok := got.FwCfg["/run/eluvixos/edge/user-data"]
	if !ok || !strings.Contains(ud, "/etc/axonwall/edge.yaml") {
		t.Fatalf("expected /run/eluvixos/edge/user-data key with intact guest payload, got map=%v", got.FwCfg)
	}

	// Wrong VMID pidfile must STILL be rejected after legacy prefix rewrite.
	bad := spec
	bad.Args = []string{"-pidfile", "/run/axonwall/pids/vm-999.pid"}
	if _, err := validateAndNormalizeVMSpec(bad); err == nil {
		t.Fatal("expected mismatched VMID pidfile to still fail validation")
	}
}

func TestStageLibvirtBootAssets_PersistsAndRecoversHostedEdge100Backup(t *testing.T) {
	tmpDir := t.TempDir()
	origLibvirtPidDir := libvirtPidDir
	origPersistDir := hostedEdgePersistDir
	libvirtPidDir = filepath.Join(tmpDir, "run-libvirt")
	hostedEdgePersistDir = filepath.Join(tmpDir, "persist-edge-100")
	t.Cleanup(func() {
		libvirtPidDir = origLibvirtPidDir
		hostedEdgePersistDir = origPersistDir
	})

	// Stage 1: kernel exists in initial source dir; verify stageLibvirtBootAssets
	// populates BOTH /run/libvirt/qemu/axonwall-edge-100 and hostedEdgePersistDir.
	srcDir := filepath.Join(tmpDir, "src")
	if err := os.MkdirAll(srcDir, 0755); err != nil {
		t.Fatal(err)
	}
	efiSrc := filepath.Join(srcDir, "axonwall-edge-sku-vm-virtio.efi")
	initrdSrc := filepath.Join(srcDir, "devnodes.cpio")
	udSrc := filepath.Join(srcDir, "user-data")
	mdSrc := filepath.Join(srcDir, "meta-data")
	for p, body := range map[string]string{
		efiSrc:    "MZ-EFI-PAYLOAD",
		initrdSrc: "CPIO-DEVNODES",
		udSrc:     "#cloud-config\nhostname: zeus\n",
		mdSrc:     "{\"instance-id\":\"zeus\"}\n",
	} {
		if err := os.WriteFile(p, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}

	spec := CompiledVmSpec{
		VMID:       100,
		Name:       "axonwall-edge-ngfw",
		Runtime:    "libvirt",
		Diskless:   true,
		KernelPath: efiSrc,
		InitrdPath: initrdSrc,
		Args: []string{
			"-fw_cfg", "name=opt/org.axonwall/user-data,file=" + udSrc,
			"-fw_cfg", "name=opt/org.axonwall/meta-data,file=" + mdSrc,
		},
	}

	if err := stageLibvirtBootAssets(spec, nil); err != nil {
		t.Fatalf("initial stageLibvirtBootAssets failed: %v", err)
	}
	for _, base := range []string{"axonwall-edge-sku-vm-virtio.efi", "devnodes.cpio", "user-data", "meta-data"} {
		if _, err := os.Stat(filepath.Join(hostedEdgePersistDir, base)); err != nil {
			t.Fatalf("expected persistent backup %s in %s: %v", base, hostedEdgePersistDir, err)
		}
	}

	// Stage 2: simulate reboot + OTA .deb upgrade where /run tmpfs is wiped AND
	// original /usr/lib/eluvixos/edge/slot-A/*.efi was not bundled in the .deb.
	if err := os.RemoveAll(libvirtPidDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(efiSrc); err != nil {
		t.Fatal(err)
	}
	if err := stageLibvirtBootAssets(spec, nil); err != nil {
		t.Fatalf("recovery stageLibvirtBootAssets from persistent backup failed: %v", err)
	}
	recoveredEfi := filepath.Join(libvirtStageDir(100), "axonwall-edge-sku-vm-virtio.efi")
	data, err := os.ReadFile(recoveredEfi)
	if err != nil || string(data) != "MZ-EFI-PAYLOAD" {
		t.Fatalf("recovered EFI = %q (err=%v), want MZ-EFI-PAYLOAD", string(data), err)
	}
}

func TestMacCollidesWithGuestOrLibvirtTap_DetectsIchabodWanBridgeCollisionAndIsIdempotent(t *testing.T) {
	// Ichabod exact MACs:
	// - Guest zeus WAN MAC: 60:be:b4:08:9c:34
	// - Host physical enp2s0 UAA MAC before reassignment: 60:be:b4:08:9c:34
	// - Host libvirt TAP vnet0 sysfs MAC: fe:be:b4:08:9c:34
	// - Host physical enp2s0 LAA MAC after reassignment: 62:be:b4:08:9c:34
	if !macCollidesWithGuestOrLibvirtTap("60:be:b4:08:9c:34", "vnet0", "60:be:b4:08:9c:34") {
		t.Fatal("expected exact guest MAC match to collide")
	}
	if !macCollidesWithGuestOrLibvirtTap("60:be:b4:08:9c:34", "vnet0", "fe:be:b4:08:9c:34") {
		t.Fatal("expected libvirt fe:-prefixed vnet0 TAP MAC to detect UAA hardware NIC collision")
	}
	// Once reassigned to locally-administered 62:be:b4:08:9c:34, EnsureBridge's
	// vnet0 scan MUST NOT treat 62:be:b4:08:9c:34 as colliding again.
	if macCollidesWithGuestOrLibvirtTap("62:be:b4:08:9c:34", "vnet0", "fe:be:b4:08:9c:34") {
		t.Fatal("expected reassigned locally-administered MAC 62:be:... to be idempotent against fe:be:...")
	}
	// Unrelated LAN NIC enp3s0 (60:be:b4:08:9c:35) vs vnet1 (fe:24:11:00:64:01) must not collide.
	if macCollidesWithGuestOrLibvirtTap("60:be:b4:08:9c:35", "vnet1", "fe:24:11:00:64:01") {
		t.Fatal("unrelated NIC MAC should not collide")
	}

	brMac, ok := distinctLocallyAdministeredBridgeMac("60:be:b4:08:9c:34", "62:be:b4:08:9c:34")
	if !ok || brMac == "60:be:b4:08:9c:34" || brMac == "62:be:b4:08:9c:34" {
		t.Fatalf("distinctLocallyAdministeredBridgeMac = (%q, %v), want distinct LAA MAC", brMac, ok)
	}
}
