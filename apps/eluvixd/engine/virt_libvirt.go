package engine

import (
	"bytes"
	"crypto/sha256"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var (
	virshRunner = func(args ...string) ([]byte, error) {
		full := append([]string{"-c", "qemu:///system"}, args...)
		return exec.Command("virsh", full...).CombinedOutput()
	}
	virshLookPath   = exec.LookPath
	libvirtPidDir   = "/run/libvirt/qemu"
	nativeNvramDir  = "/var/lib/eluvixos/nvram"
	libvirtNvramDir = "/var/lib/libvirt/qemu/nvram"
	kvmAvailable    = func() bool { _, err := os.Stat("/dev/kvm"); return err == nil }
)

func libvirtDomainName(vmid int) string {
	return fmt.Sprintf("axonwall-vm-%d", vmid)
}

func libvirtDomainUUID(vmid int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("axonwall-libvirt-domain-vm-%d", vmid)))
	// Set RFC 4122 version 5 and variant 10xx bits for a valid deterministic UUID.
	sum[6] = (sum[6] & 0x0f) | 0x50
	sum[8] = (sum[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

func libvirtSerialSocketPath(vmid int) string {
	return filepath.Join(libvirtPidDir, fmt.Sprintf("axonwall-vm-%d.serial.sock", vmid))
}

func libvirtVncSocketPath(vmid int) string {
	return filepath.Join(libvirtPidDir, fmt.Sprintf("axonwall-vm-%d.vnc.sock", vmid))
}

func libvirtQgaSocketPath(vmid int) string {
	return filepath.Join(libvirtPidDir, fmt.Sprintf("axonwall-vm-%d.qga.sock", vmid))
}

func nativeNvramPath(vmid int) string {
	return filepath.Join(nativeNvramDir, fmt.Sprintf("vm-%d.fd", vmid))
}

func libvirtNvramPath(vmid int) string {
	return filepath.Join(libvirtNvramDir, fmt.Sprintf("axonwall-vm-%d_VARS.fd", vmid))
}

func libvirtStageDir(vmid int) string {
	return filepath.Join(libvirtPidDir, fmt.Sprintf("axonwall-edge-%d", vmid))
}

func stagedLibvirtBootPath(vmid int, srcPath string) string {
	return filepath.Join(libvirtStageDir(vmid), filepath.Base(srcPath))
}

func libvirtAvailable() bool {
	if _, err := virshLookPath("virsh"); err != nil {
		return false
	}
	if _, err := virshRunner("version"); err != nil {
		return false
	}
	return true
}

func resolveOvmfPaths(secureBoot bool) (string, string) {
	type ovmfPair struct {
		code    string
		vars    string
		secboot bool
	}
	candidates := []ovmfPair{
		{code: "/usr/share/OVMF/OVMF_CODE_4M.fd", vars: "/usr/share/OVMF/OVMF_VARS_4M.fd", secboot: false},
		{code: "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd", vars: "/usr/share/OVMF/OVMF_VARS_4M.fd", secboot: true},
		{code: "/usr/share/OVMF/x64/OVMF_CODE.4m.fd", vars: "/usr/share/OVMF/x64/OVMF_VARS.4m.fd", secboot: false},
		{code: "/usr/share/OVMF/x64/OVMF_CODE.secboot.4m.fd", vars: "/usr/share/OVMF/x64/OVMF_VARS.4m.fd", secboot: true},
		{code: "/usr/share/edk2/x64/OVMF_CODE.4m.fd", vars: "/usr/share/edk2/x64/OVMF_VARS.4m.fd", secboot: false},
		{code: "/usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd", vars: "/usr/share/edk2/x64/OVMF_VARS.4m.fd", secboot: true},
		{code: "/usr/share/OVMF/OVMF_CODE.fd", vars: "/usr/share/OVMF/OVMF_VARS.fd", secboot: false},
		{code: "/usr/share/edk2/ovmf/OVMF_CODE.fd", vars: "/usr/share/edk2/ovmf/OVMF_VARS.fd", secboot: false},
	}

	// First pass: matching secboot preference on disk
	for _, c := range candidates {
		if c.secboot != secureBoot {
			continue
		}
		if _, err := os.Stat(c.code); err == nil {
			return c.code, c.vars
		}
	}
	// Second pass: any existing OVMF binary on disk
	for _, c := range candidates {
		if _, err := os.Stat(c.code); err == nil {
			return c.code, c.vars
		}
	}
	if secureBoot {
		return "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd", "/usr/share/OVMF/OVMF_VARS_4M.fd"
	}
	return "/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_VARS_4M.fd"
}

func argsContainFlagOrToken(args []string, substr string) bool {
	for _, a := range args {
		if a == substr || strings.Contains(a, substr) {
			return true
		}
	}
	return false
}

// validateLibvirtSupportedSpec fails closed when a libvirt-runtime spec uses
// features that BuildLibvirtDomainXML does not yet translate into libvirt XML.
func validateLibvirtSupportedSpec(spec CompiledVmSpec) error {
	if len(spec.VirtioFsShares) > 0 || argsContainFlagOrToken(spec.Args, "vhost-user-fs-pci") {
		return fmt.Errorf("feature virtiofs not yet supported on libvirt runtime")
	}
	if len(spec.PciPassthrough) > 0 || argsContainFlagOrToken(spec.Args, "vfio-pci") {
		return fmt.Errorf("feature PCI passthrough not yet supported on libvirt runtime")
	}
	if len(spec.UsbPassthrough) > 0 || argsContainFlagOrToken(spec.Args, "usb-host") {
		return fmt.Errorf("feature USB passthrough not yet supported on libvirt runtime")
	}
	if spec.CloudInit != nil || argsContainFlagOrToken(spec.Args, "-cidata.iso") {
		return fmt.Errorf("feature cloud-init ISO not yet supported on libvirt runtime")
	}
	return nil
}

type xmlLibvirtDomain struct {
	XMLName  xml.Name           `xml:"domain"`
	Type     string             `xml:"type,attr"`
	Name     string             `xml:"name"`
	UUID     string             `xml:"uuid,omitempty"`
	Title    string             `xml:"title,omitempty"`
	Metadata *xmlLibvirtMeta    `xml:"metadata,omitempty"`
	Memory   xmlLibvirtMemory   `xml:"memory"`
	VCPU     xmlLibvirtVCPU     `xml:"vcpu"`
	Sysinfo  *xmlLibvirtSysinfo `xml:"sysinfo,omitempty"`
	OS       xmlLibvirtOS       `xml:"os"`
	Features *xmlLibvirtFeats   `xml:"features,omitempty"`
	CPU      xmlLibvirtCPU      `xml:"cpu"`
	Devices  xmlLibvirtDevices  `xml:"devices"`
}

type xmlLibvirtSysinfo struct {
	Type    string                   `xml:"type,attr"`
	Entries []xmlLibvirtSysinfoEntry `xml:"entry,omitempty"`
}

type xmlLibvirtSysinfoEntry struct {
	Name string `xml:"name,attr"`
	File string `xml:"file,attr"`
}

type xmlLibvirtMeta struct {
	AxonwallVM xmlAxonwallMetaVM `xml:"https://axonwall.com/xmlns/libvirt/1.0 vm"`
}

type xmlAxonwallMetaVM struct {
	XMLName xml.Name `xml:"https://axonwall.com/xmlns/libvirt/1.0 vm"`
	VMID    int      `xml:"vmid,attr"`
	HA      bool     `xml:"ha,attr,omitempty"`
}

type xmlLibvirtMemory struct {
	Unit  string `xml:"unit,attr"`
	Value int    `xml:",chardata"`
}

type xmlLibvirtVCPU struct {
	Placement string `xml:"placement,attr"`
	Value     int    `xml:",chardata"`
}

type xmlLibvirtOS struct {
	Type    xmlLibvirtOSType  `xml:"type"`
	Kernel  string            `xml:"kernel,omitempty"`
	Initrd  string            `xml:"initrd,omitempty"`
	Cmdline string            `xml:"cmdline,omitempty"`
	Loader  *xmlLibvirtLoader `xml:"loader,omitempty"`
	Nvram   *xmlLibvirtNvram  `xml:"nvram,omitempty"`
}

type xmlLibvirtOSType struct {
	Arch    string `xml:"arch,attr"`
	Machine string `xml:"machine,attr"`
	Value   string `xml:",chardata"`
}

type xmlLibvirtLoader struct {
	ReadOnly string `xml:"readonly,attr"`
	Type     string `xml:"type,attr"`
	Secure   string `xml:"secure,attr,omitempty"`
	Value    string `xml:",chardata"`
}

type xmlLibvirtNvram struct {
	Template string `xml:"template,attr,omitempty"`
	Value    string `xml:",chardata"`
}

type xmlLibvirtFeats struct {
	ACPI *struct{}        `xml:"acpi,omitempty"`
	APIC *struct{}        `xml:"apic,omitempty"`
	SMM  *xmlLibvirtState `xml:"smm,omitempty"`
}

type xmlLibvirtState struct {
	State string `xml:"state,attr"`
}

type xmlLibvirtCPU struct {
	Mode     string              `xml:"mode,attr"`
	Topology xmlLibvirtTopology  `xml:"topology"`
}

type xmlLibvirtTopology struct {
	Sockets int `xml:"sockets,attr"`
	Dies    int `xml:"dies,attr"`
	Cores   int `xml:"cores,attr"`
	Threads int `xml:"threads,attr"`
}

type xmlLibvirtDevices struct {
	Emulator   string               `xml:"emulator"`
	Disks      []xmlLibvirtDisk     `xml:"disk,omitempty"`
	Interfaces []xmlLibvirtIface    `xml:"interface,omitempty"`
	Serial     *xmlLibvirtSerial    `xml:"serial,omitempty"`
	Console    *xmlLibvirtConsole   `xml:"console,omitempty"`
	Channels   []xmlLibvirtChannel  `xml:"channel,omitempty"`
	Graphics   *xmlLibvirtGraphics  `xml:"graphics,omitempty"`
	TPM        *xmlLibvirtTPM       `xml:"tpm,omitempty"`
	Watchdog   *xmlLibvirtWatchdog  `xml:"watchdog,omitempty"`
}

type xmlLibvirtDisk struct {
	Type     string               `xml:"type,attr"`
	Device   string               `xml:"device,attr"`
	Driver   xmlLibvirtDiskDriver `xml:"driver"`
	Source   xmlLibvirtDiskSource `xml:"source"`
	Target   xmlLibvirtDiskTarget `xml:"target"`
	ReadOnly *struct{}            `xml:"readonly,omitempty"`
}

type xmlLibvirtDiskDriver struct {
	Name    string `xml:"name,attr"`
	Type    string `xml:"type,attr"`
	Cache   string `xml:"cache,attr,omitempty"`
	Discard string `xml:"discard,attr,omitempty"`
}

type xmlLibvirtDiskSource struct {
	Dev  string `xml:"dev,attr,omitempty"`
	File string `xml:"file,attr,omitempty"`
}

type xmlLibvirtDiskTarget struct {
	Dev string `xml:"dev,attr"`
	Bus string `xml:"bus,attr"`
}

type xmlLibvirtIface struct {
	Type   string                 `xml:"type,attr"`
	MAC    *xmlLibvirtMac         `xml:"mac,omitempty"`
	Source xmlLibvirtBridgeSrc    `xml:"source"`
	Vlan   *xmlLibvirtVlan        `xml:"vlan,omitempty"`
	Model  *xmlLibvirtModel       `xml:"model,omitempty"`
	Driver *xmlLibvirtIfaceDriver `xml:"driver,omitempty"`
}

type xmlLibvirtIfaceDriver struct {
	Name   string `xml:"name,attr"`
	Queues int    `xml:"queues,attr,omitempty"`
}

type xmlLibvirtMac struct {
	Address string `xml:"address,attr"`
}

type xmlLibvirtBridgeSrc struct {
	Bridge string `xml:"bridge,attr"`
}

type xmlLibvirtVlan struct {
	Tag xmlLibvirtVlanTag `xml:"tag"`
}

type xmlLibvirtVlanTag struct {
	ID int `xml:"id,attr"`
}

type xmlLibvirtModel struct {
	Type string `xml:"type,attr"`
}

type xmlLibvirtSerial struct {
	Type   string                 `xml:"type,attr"`
	Source xmlLibvirtUnixSource   `xml:"source"`
	Target xmlLibvirtSerialTarget `xml:"target"`
}

type xmlLibvirtSerialTarget struct {
	Type  string                 `xml:"type,attr"`
	Port  string                 `xml:"port,attr"`
	Model *xmlLibvirtSerialModel `xml:"model,omitempty"`
}

type xmlLibvirtSerialModel struct {
	Name string `xml:"name,attr"`
}

type xmlLibvirtConsole struct {
	Type   string                  `xml:"type,attr"`
	Source xmlLibvirtUnixSource    `xml:"source"`
	Target xmlLibvirtConsoleTarget `xml:"target"`
}

type xmlLibvirtConsoleTarget struct {
	Type string `xml:"type,attr"`
	Port string `xml:"port,attr"`
}

type xmlLibvirtChannel struct {
	Type   string                  `xml:"type,attr"`
	Source xmlLibvirtUnixSource    `xml:"source"`
	Target xmlLibvirtChannelTarget `xml:"target"`
}

type xmlLibvirtChannelTarget struct {
	Type string `xml:"type,attr"`
	Name string `xml:"name,attr"`
}

type xmlLibvirtUnixSource struct {
	Mode string `xml:"mode,attr"`
	Path string `xml:"path,attr"`
}

type xmlLibvirtGraphics struct {
	Type   string `xml:"type,attr"`
	Socket string `xml:"socket,attr"`
}

type xmlLibvirtTPM struct {
	Model   string                `xml:"model,attr"`
	Backend xmlLibvirtTPMBackend  `xml:"backend"`
}

type xmlLibvirtTPMBackend struct {
	Type    string `xml:"type,attr"`
	Version string `xml:"version,attr"`
}

type xmlLibvirtWatchdog struct {
	Model  string `xml:"model,attr"`
	Action string `xml:"action,attr"`
}

func inferSpecBios(spec CompiledVmSpec) string {
	b := strings.ToLower(strings.TrimSpace(spec.Bios))
	if b == "ovmf" || b == "seabios" {
		return b
	}
	for _, a := range spec.Args {
		if strings.Contains(a, "OVMF") || strings.Contains(a, "/var/lib/eluvixos/nvram/") {
			return "ovmf"
		}
	}
	return "seabios"
}

func inferSpecWatchdog(spec CompiledVmSpec) string {
	w := strings.ToLower(strings.TrimSpace(spec.Watchdog))
	if w == "i6300esb" || w == "ib700" {
		return w
	}
	for _, a := range spec.Args {
		if a == "i6300esb" {
			return "i6300esb"
		}
		if a == "ib700" {
			return "ib700"
		}
	}
	return ""
}

func inferSpecAgent(spec CompiledVmSpec) bool {
	if spec.Agent {
		return true
	}
	for _, a := range spec.Args {
		if strings.Contains(a, "org.qemu.guest_agent.0") {
			return true
		}
	}
	return false
}

func deterministicMacForVMNic(vmid, idx int) string {
	hexVmid := fmt.Sprintf("%04x", vmid&0xffff)
	return fmt.Sprintf("bc:24:11:%s:%s:%02x", hexVmid[0:2], hexVmid[2:4], idx&0xff)
}

func normalizeDiskZvolDevPath(vmid, idx int, d VmDisk, defaultPool string) string {
	zvol := strings.TrimSpace(d.Zvol)
	if zvol == "" {
		zvol = strings.TrimSpace(d.ResolvedZvol)
	}
	if zvol == "" {
		pool := strings.TrimSpace(d.Pool)
		if pool == "" {
			pool = defaultPool
		}
		if pool == "" {
			pool = "tank"
		}
		zvol = fmt.Sprintf("%s/vms/vm-%d-disk-%d", pool, vmid, idx)
	}
	if strings.HasPrefix(zvol, "/dev/zvol/") {
		return zvol
	}
	return "/dev/zvol/" + strings.TrimPrefix(zvol, "/")
}

type fwCfgPair struct {
	Name string
	File string
}

func inferKernelInitrd(spec CompiledVmSpec) (kernel, initrd, cmdline string) {
	kernel = strings.TrimSpace(spec.KernelPath)
	initrd = strings.TrimSpace(spec.InitrdPath)
	cmdline = strings.TrimSpace(spec.KernelArgs)
	for i := 0; i < len(spec.Args)-1; i++ {
		switch spec.Args[i] {
		case "-kernel":
			if kernel == "" {
				kernel = strings.TrimSpace(spec.Args[i+1])
			}
		case "-initrd":
			if initrd == "" {
				initrd = strings.TrimSpace(spec.Args[i+1])
			}
		case "-append":
			if cmdline == "" {
				cmdline = strings.TrimSpace(spec.Args[i+1])
			}
		}
	}
	if kernel != "" && initrd == "" && spec.VMID == 100 {
		if _, err := os.Stat("/run/eluvixos/edge/devnodes.cpio"); err == nil {
			initrd = "/run/eluvixos/edge/devnodes.cpio"
		}
	}
	return kernel, initrd, cmdline
}

func extractFwCfgEntries(spec CompiledVmSpec) []fwCfgPair {
	var out []fwCfgPair
	seen := make(map[string]bool)
	for i := 0; i < len(spec.Args)-1; i++ {
		if spec.Args[i] != "-fw_cfg" {
			continue
		}
		var name, file string
		for _, part := range strings.Split(spec.Args[i+1], ",") {
			if strings.HasPrefix(part, "name=") {
				name = strings.TrimSpace(strings.TrimPrefix(part, "name="))
			} else if strings.HasPrefix(part, "file=") {
				file = strings.TrimSpace(strings.TrimPrefix(part, "file="))
			}
		}
		if name != "" && file != "" && !seen[name] {
			seen[name] = true
			out = append(out, fwCfgPair{Name: name, File: file})
		}
	}
	return out
}

func chownPathLibvirtQemu(path string) {
	if os.Geteuid() != 0 {
		return
	}
	u, err := user.Lookup("libvirt-qemu")
	if err != nil {
		return
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	if uid > 0 && gid > 0 {
		_ = os.Chown(path, uid, gid)
	}
}

func readFileNoFollow(src string) ([]byte, error) {
	fd, err := syscall.Open(src, syscall.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), src)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", src)
	}
	return io.ReadAll(f)
}

func copyFileAtomicPrivate(src, dst string, mode os.FileMode, chownLibvirt bool) error {
	data, err := readFileNoFollow(src)
	if err != nil {
		return fmt.Errorf("failed reading %s: %w", src, err)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
		return fmt.Errorf("failed creating staging dir %s: %w", filepath.Dir(dst), err)
	}
	if chownLibvirt {
		chownPathLibvirtQemu(filepath.Dir(dst))
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".stage-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if chownLibvirt {
		chownPathLibvirtQemu(tmpPath)
	}
	return os.Rename(tmpPath, dst)
}

func extractNicMetaFromArgs(args []string, idx int, tapName string) (mac string, queues int) {
	netdevID := fmt.Sprintf("net%d", idx)
	if tapName != "" {
		for i := 0; i < len(args)-1; i++ {
			if args[i] != "-netdev" {
				continue
			}
			val := args[i+1]
			if strings.Contains(val, "ifname="+tapName) {
				for _, part := range strings.Split(val, ",") {
					if strings.HasPrefix(part, "id=") {
						netdevID = strings.TrimSpace(strings.TrimPrefix(part, "id="))
					} else if strings.HasPrefix(part, "queues=") {
						if q, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(part, "queues="))); err == nil && q > 0 {
							queues = q
						}
					}
				}
				break
			}
		}
	}
	if queues == 0 {
		for i := 0; i < len(args)-1; i++ {
			if args[i] != "-netdev" {
				continue
			}
			val := args[i+1]
			if strings.Contains(val, "id="+netdevID+",") || strings.HasSuffix(val, "id="+netdevID) {
				for _, part := range strings.Split(val, ",") {
					if strings.HasPrefix(part, "queues=") {
						if q, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(part, "queues="))); err == nil && q > 0 {
							queues = q
						}
					}
				}
				break
			}
		}
	}
	for i := 0; i < len(args)-1; i++ {
		if args[i] != "-device" {
			continue
		}
		val := args[i+1]
		if strings.Contains(val, "netdev="+netdevID+",") || strings.HasSuffix(val, "netdev="+netdevID) {
			for _, part := range strings.Split(val, ",") {
				if strings.HasPrefix(part, "mac=") {
					mac = strings.TrimSpace(strings.TrimPrefix(part, "mac="))
				}
			}
			break
		}
	}
	return mac, queues
}

func stageLibvirtBootAssets(spec CompiledVmSpec, logger func(format string, args ...any)) error {
	mergedFwCfg := make(map[string]string, len(spec.FwCfg)+len(spec.FwCfgFiles))
	for k, v := range spec.FwCfg {
		mergedFwCfg[k] = v
	}
	for _, f := range spec.FwCfgFiles {
		if strings.TrimSpace(f.Path) != "" {
			mergedFwCfg[f.Path] = f.Content
		}
	}
	if len(mergedFwCfg) > 0 {
		if err := writeFwCfgFiles(mergedFwCfg); err != nil {
			return err
		}
	}
	if spec.VMID == 100 {
		_ = ensureHostedEdgeDevNodesInitrd(spec.Args, "/run/eluvixos/edge/devnodes.cpio", logger)
	}
	kernel, initrd, _ := inferKernelInitrd(spec)
	if kernel != "" && initrd != "" && filepath.Base(kernel) == filepath.Base(initrd) {
		return fmt.Errorf("kernel and initrd cannot share the same basename %q", filepath.Base(kernel))
	}
	fwEntries := extractFwCfgEntries(spec)
	if kernel == "" && initrd == "" && len(fwEntries) == 0 {
		return nil
	}

	stageDir := libvirtStageDir(spec.VMID)
	if err := os.MkdirAll(stageDir, 0700); err != nil {
		return fmt.Errorf("failed creating libvirt boot staging dir %s: %w", stageDir, err)
	}
	chownPathLibvirtQemu(stageDir)

	if kernel != "" && spec.VMID == 100 {
		kernel = resolveHostedEdgeKernelPath(kernel)
	}
	if kernel != "" {
		if err := copyFileAtomicPrivate(kernel, stagedLibvirtBootPath(spec.VMID, kernel), 0444, true); err != nil {
			return fmt.Errorf("failed staging kernel %s: %w", kernel, err)
		}
	}
	if initrd != "" {
		if err := copyFileAtomicPrivate(initrd, stagedLibvirtBootPath(spec.VMID, initrd), 0444, true); err != nil {
			return fmt.Errorf("failed staging initrd %s: %w", initrd, err)
		}
	}
	for _, entry := range fwEntries {
		if err := copyFileAtomicPrivate(entry.File, stagedLibvirtBootPath(spec.VMID, entry.File), 0400, true); err != nil {
			return fmt.Errorf("failed staging fw_cfg %s (%s): %w", entry.Name, entry.File, err)
		}
	}
	if spec.VMID == 100 && hostedEdgePersistDir != "" {
		persistHostedEdgeStageBackup(kernel, initrd, fwEntries)
	}
	return nil
}

func persistHostedEdgeStageBackup(kernel, initrd string, fwEntries []fwCfgPair) {
	if err := os.MkdirAll(hostedEdgePersistDir, 0700); err != nil {
		return
	}
	chownPathLibvirtQemu(hostedEdgePersistDir)
	if kernel != "" {
		dst := filepath.Join(hostedEdgePersistDir, filepath.Base(kernel))
		if filepath.Clean(kernel) != filepath.Clean(dst) {
			_ = copyFileAtomicPrivate(kernel, dst, 0444, true)
		}
	}
	if initrd != "" {
		dst := filepath.Join(hostedEdgePersistDir, filepath.Base(initrd))
		if filepath.Clean(initrd) != filepath.Clean(dst) {
			_ = copyFileAtomicPrivate(initrd, dst, 0444, true)
		}
	}
	for _, entry := range fwEntries {
		dst := filepath.Join(hostedEdgePersistDir, filepath.Base(entry.File))
		if filepath.Clean(entry.File) != filepath.Clean(dst) {
			_ = copyFileAtomicPrivate(entry.File, dst, 0400, true)
		}
	}
}

// BuildLibvirtDomainXML renders an escaped libvirt <domain type='kvm'> XML definition
// directly from CompiledVmSpec using encoding/xml structs.
func BuildLibvirtDomainXML(spec CompiledVmSpec, defaultPool string) (string, error) {
	if spec.VMID < 100 {
		return "", fmt.Errorf("invalid VMID %d for libvirt domain XML", spec.VMID)
	}
	if defaultPool == "" {
		defaultPool = "tank"
	}

	cores := spec.Cores
	if cores <= 0 {
		cores = 2
	}
	sockets := spec.Sockets
	if sockets <= 0 {
		sockets = 1
	}
	totalVcpus := cores * sockets

	memKiB := spec.MemoryMb * 1024
	if memKiB <= 0 {
		memKiB = 2097152
	}

	emulator := spec.Binary
	switch emulator {
	case "", "qemu-system-x86_64", "/usr/bin/qemu-system-x86_64":
		emulator = "/usr/bin/qemu-system-x86_64"
	case "qemu-system-aarch64", "/usr/bin/qemu-system-aarch64":
		emulator = "/usr/bin/qemu-system-aarch64"
	}

	bios := inferSpecBios(spec)
	kernelPath, initrdPath, kernelCmdline := inferKernelInitrd(spec)
	fwEntries := extractFwCfgEntries(spec)

	osCfg := xmlLibvirtOS{
		Type: xmlLibvirtOSType{
			Arch:    "x86_64",
			Machine: "q35",
			Value:   "hvm",
		},
	}
	if kernelPath != "" {
		osCfg.Kernel = stagedLibvirtBootPath(spec.VMID, kernelPath)
		if initrdPath != "" {
			osCfg.Initrd = stagedLibvirtBootPath(spec.VMID, initrdPath)
		}
		if kernelCmdline != "" {
			osCfg.Cmdline = kernelCmdline
		}
	}
	feats := &xmlLibvirtFeats{
		ACPI: &struct{}{},
		APIC: &struct{}{},
	}
	if bios == "ovmf" && kernelPath == "" {
		codePath, varsTemplate := resolveOvmfPaths(spec.SecureBoot)
		secAttr := "no"
		if spec.SecureBoot {
			secAttr = "yes"
			feats.SMM = &xmlLibvirtState{State: "on"}
		}
		osCfg.Loader = &xmlLibvirtLoader{
			ReadOnly: "yes",
			Type:     "pflash",
			Secure:   secAttr,
			Value:    codePath,
		}
		osCfg.Nvram = &xmlLibvirtNvram{
			Template: varsTemplate,
			Value:    libvirtNvramPath(spec.VMID),
		}
	}

	var disks []xmlLibvirtDisk
	if !spec.Diskless {
		virtioCount := 0
		scsiSataCount := 0
		ideCount := 0
		for idx, d := range spec.Disks {
			bus := strings.ToLower(strings.TrimSpace(d.Bus))
			if bus == "" {
				bus = "virtio"
			}
			cache := strings.ToLower(strings.TrimSpace(d.Cache))
			if cache == "" {
				cache = "none"
			}
			var targetDev string
			targetBus := bus
			switch bus {
			case "ide":
				targetDev = fmt.Sprintf("hd%c", 'a'+(ideCount%26))
				ideCount++
			case "sata", "scsi":
				targetDev = fmt.Sprintf("sd%c", 'a'+(scsiSataCount%26))
				scsiSataCount++
			case "nvme":
				// Libvirt uses scsi/sata/virtio/ide disk targets; map nvme or keep target bus clean
				targetDev = fmt.Sprintf("vd%c", 'a'+(virtioCount%26))
				targetBus = "virtio"
				virtioCount++
			default:
				targetBus = "virtio"
				targetDev = fmt.Sprintf("vd%c", 'a'+(virtioCount%26))
				virtioCount++
			}
			drv := xmlLibvirtDiskDriver{
				Name:  "qemu",
				Type:  "raw",
				Cache: cache,
			}
			if d.Discard {
				drv.Discard = "unmap"
			}
			xd := xmlLibvirtDisk{
				Type:   "block",
				Device: "disk",
				Driver: drv,
				Source: xmlLibvirtDiskSource{
					Dev: normalizeDiskZvolDevPath(spec.VMID, idx, d, defaultPool),
				},
				Target: xmlLibvirtDiskTarget{
					Dev: targetDev,
					Bus: targetBus,
				},
			}
			if d.ReadOnly {
				xd.ReadOnly = &struct{}{}
			}
			disks = append(disks, xd)
		}
	}
	if spec.Iso != "" {
		disks = append(disks, xmlLibvirtDisk{
			Type:   "file",
			Device: "cdrom",
			Driver: xmlLibvirtDiskDriver{Name: "qemu", Type: "raw"},
			Source: xmlLibvirtDiskSource{File: spec.Iso},
			Target: xmlLibvirtDiskTarget{Dev: "hdc", Bus: "ide"},
			ReadOnly: &struct{}{},
		})
	}

	var ifaces []xmlLibvirtIface
	for idx, nic := range spec.Nics {
		bridge := resolveVMNicBridge(spec.VMID, idx, nic, spec.Bridges)
		argMac, argQueues := extractNicMetaFromArgs(spec.Args, idx, nic.TapName)
		mac := strings.TrimSpace(nic.ResolvedMac)
		if mac == "" {
			mac = strings.TrimSpace(nic.Mac)
		}
		if mac == "" {
			mac = argMac
		}
		if mac == "" {
			mac = deterministicMacForVMNic(spec.VMID, idx)
		}
		model := strings.TrimSpace(nic.Model)
		if model == "" {
			model = "virtio"
		}
		iface := xmlLibvirtIface{
			Type:   "bridge",
			MAC:    &xmlLibvirtMac{Address: mac},
			Source: xmlLibvirtBridgeSrc{Bridge: bridge},
			Model:  &xmlLibvirtModel{Type: model},
		}
		if nic.VlanTag > 0 {
			iface.Vlan = &xmlLibvirtVlan{Tag: xmlLibvirtVlanTag{ID: nic.VlanTag}}
		}
		queues := nic.Queues
		if queues <= 1 && argQueues > 1 {
			queues = argQueues
		}
		if queues > 1 {
			iface.Driver = &xmlLibvirtIfaceDriver{Name: "vhost", Queues: queues}
		}
		ifaces = append(ifaces, iface)
	}

	serialSock := libvirtSerialSocketPath(spec.VMID)
	devices := xmlLibvirtDevices{
		Emulator:   emulator,
		Disks:      disks,
		Interfaces: ifaces,
		Serial: &xmlLibvirtSerial{
			Type:   "unix",
			Source: xmlLibvirtUnixSource{Mode: "bind", Path: serialSock},
			Target: xmlLibvirtSerialTarget{
				Type:  "isa-serial",
				Port:  "0",
				Model: &xmlLibvirtSerialModel{Name: "isa-serial"},
			},
		},
		Console: &xmlLibvirtConsole{
			Type:   "unix",
			Source: xmlLibvirtUnixSource{Mode: "bind", Path: serialSock},
			Target: xmlLibvirtConsoleTarget{Type: "serial", Port: "0"},
		},
		Graphics: &xmlLibvirtGraphics{
			Type:   "vnc",
			Socket: libvirtVncSocketPath(spec.VMID),
		},
	}

	if inferSpecAgent(spec) {
		devices.Channels = append(devices.Channels, xmlLibvirtChannel{
			Type:   "unix",
			Source: xmlLibvirtUnixSource{Mode: "bind", Path: libvirtQgaSocketPath(spec.VMID)},
			Target: xmlLibvirtChannelTarget{Type: "virtio", Name: "org.qemu.guest_agent.0"},
		})
	}
	if spec.Tpm2 {
		devices.TPM = &xmlLibvirtTPM{
			Model: "tpm-crb",
			Backend: xmlLibvirtTPMBackend{
				Type:    "emulator",
				Version: "2.0",
			},
		}
	}
	if wd := inferSpecWatchdog(spec); wd != "" {
		devices.Watchdog = &xmlLibvirtWatchdog{
			Model:  wd,
			Action: "reset",
		}
	}

	domainType := "kvm"
	cpuMode := "host-passthrough"
	if !kvmAvailable() {
		domainType = "qemu"
		cpuMode = "maximum"
	}

	var sysinfo *xmlLibvirtSysinfo
	if len(fwEntries) > 0 {
		entries := make([]xmlLibvirtSysinfoEntry, 0, len(fwEntries))
		for _, e := range fwEntries {
			entries = append(entries, xmlLibvirtSysinfoEntry{
				Name: e.Name,
				File: stagedLibvirtBootPath(spec.VMID, e.File),
			})
		}
		sysinfo = &xmlLibvirtSysinfo{
			Type:    "fwcfg",
			Entries: entries,
		}
	}

	dom := xmlLibvirtDomain{
		Type:  domainType,
		Name:  libvirtDomainName(spec.VMID),
		UUID:  libvirtDomainUUID(spec.VMID),
		Title: spec.Name,
		Metadata: &xmlLibvirtMeta{
			AxonwallVM: xmlAxonwallMetaVM{
				VMID: spec.VMID,
			},
		},
		Memory:  xmlLibvirtMemory{Unit: "KiB", Value: memKiB},
		VCPU:    xmlLibvirtVCPU{Placement: "static", Value: totalVcpus},
		Sysinfo: sysinfo,
		OS:      osCfg,
		Features: feats,
		CPU: xmlLibvirtCPU{
			Mode: cpuMode,
			Topology: xmlLibvirtTopology{
				Sockets: sockets,
				Dies:    1,
				Cores:   cores,
				Threads: 1,
			},
		},
		Devices: devices,
	}

	var buf bytes.Buffer
	enc := xml.NewEncoder(&buf)
	enc.Indent("", "  ")
	if err := enc.Encode(dom); err != nil {
		return "", err
	}
	buf.WriteByte('\n')
	return buf.String(), nil
}

func provisionLibvirtZvols(spec CompiledVmSpec, defaultPool string, logger func(format string, args ...any)) error {
	if spec.Diskless {
		return nil
	}
	for idx, disk := range spec.Disks {
		pool := disk.Pool
		if pool == "" {
			pool = defaultPool
		}
		if pool == "" {
			pool = "tank"
		}
		if !validZfsPoolName(pool) {
			return fmt.Errorf("invalid ZFS pool name: %s", pool)
		}
		zvolName := strings.TrimPrefix(disk.Zvol, "/dev/zvol/")
		if zvolName == "" {
			zvolName = strings.TrimPrefix(disk.ResolvedZvol, "/dev/zvol/")
		}
		if zvolName == "" {
			zvolName = fmt.Sprintf("%s/vms/vm-%d-disk-%d", pool, spec.VMID, idx)
		}
		if !validZfsPath(zvolName, true) {
			return fmt.Errorf("invalid ZFS zvol path: %s", zvolName)
		}
		devPath := fmt.Sprintf("/dev/zvol/%s", zvolName)
		if _, err := os.Stat(devPath); os.IsNotExist(err) {
			sizeGb := disk.SizeGb
			if sizeGb <= 0 {
				sizeGb = 32
			}
			if logger != nil {
				logger("Provisioning ZVOL disk %s (%d GB)...", zvolName, sizeGb)
			}
			cmd := exec.Command("zfs", "create", "-p", "-V", fmt.Sprintf("%dG", sizeGb),
				"-o", "compression=lz4", "-o", "volblocksize=16k", zvolName)
			if out, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("zvol creation failed: %s (%v)", strings.TrimSpace(string(out)), err)
			}
		}
	}
	return nil
}

func libvirtDefineAndStart(spec CompiledVmSpec, defaultPool string, logger func(format string, args ...any)) error {
	if err := validateLibvirtSupportedSpec(spec); err != nil {
		return err
	}
	if err := provisionLibvirtZvols(spec, defaultPool, logger); err != nil {
		return err
	}
	if err := stageLibvirtBootAssets(spec, logger); err != nil {
		return err
	}
	if st, _ := libvirtState(spec.VMID); st == "stopped" {
		_ = os.Remove(libvirtSerialSocketPath(spec.VMID))
		_ = os.Remove(libvirtVncSocketPath(spec.VMID))
		_ = os.Remove(libvirtQgaSocketPath(spec.VMID))
	}
	xmlStr, err := BuildLibvirtDomainXML(spec, defaultPool)
	if err != nil {
		return err
	}

	tmpFile, err := os.CreateTemp("", fmt.Sprintf("axonwall-vm-%d-*.xml", spec.VMID))
	if err != nil {
		return fmt.Errorf("failed to create temp domain XML: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	if _, err := tmpFile.WriteString(xmlStr); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to write temp domain XML: %w", err)
	}
	if err := tmpFile.Chmod(0600); err != nil {
		_ = tmpFile.Close()
		return err
	}
	_ = tmpFile.Close()

	if out, err := virshRunner("define", tmpPath); err != nil {
		return fmt.Errorf("virsh define failed: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	_, _ = virshRunner("autostart", "--disable", libvirtDomainName(spec.VMID))
	for idx, nic := range spec.Nics {
		bridge := resolveVMNicBridge(spec.VMID, idx, nic, spec.Bridges)
		tap := strings.TrimSpace(nic.TapName)
		if tap == "" {
			tap = fmt.Sprintf("tap%di%d", spec.VMID, idx)
		}
		argMac, _ := extractNicMetaFromArgs(spec.Args, idx, tap)
		mac := strings.TrimSpace(nic.ResolvedMac)
		if mac == "" {
			mac = strings.TrimSpace(nic.Mac)
		}
		if mac == "" {
			mac = argMac
		}
		if mac == "" {
			mac = deterministicMacForVMNic(spec.VMID, idx)
		}
		ensureUniqueDelegatedBridgeMemberMac(bridge, tap, mac, logger)
	}
	domName := libvirtDomainName(spec.VMID)
	if out, err := virshRunner("start", domName); err != nil {
		return fmt.Errorf("virsh start failed: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func libvirtStop(vmid int, force bool) error {
	domName := libvirtDomainName(vmid)
	if force {
		out, err := virshRunner("destroy", domName)
		if err != nil {
			msg := strings.ToLower(string(out))
			if strings.Contains(msg, "not running") || strings.Contains(msg, "domain not found") || strings.Contains(msg, "failed to get domain") {
				return nil
			}
			return fmt.Errorf("virsh destroy failed: %s (%w)", strings.TrimSpace(string(out)), err)
		}
		return nil
	}

	if out, err := virshRunner("shutdown", domName); err != nil {
		msg := strings.ToLower(string(out))
		if strings.Contains(msg, "not running") || strings.Contains(msg, "domain not found") || strings.Contains(msg, "failed to get domain") {
			return nil
		}
		return fmt.Errorf("virsh shutdown failed: %s (%w)", strings.TrimSpace(string(out)), err)
	}

	for i := 0; i < 20; i++ {
		st, _ := libvirtState(vmid)
		if st == "stopped" {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}

	out, err := virshRunner("destroy", domName)
	if err != nil {
		msg := strings.ToLower(string(out))
		if strings.Contains(msg, "not running") || strings.Contains(msg, "domain not found") || strings.Contains(msg, "failed to get domain") {
			return nil
		}
		return fmt.Errorf("virsh destroy fallback failed: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func libvirtReset(vmid int) error {
	out, err := virshRunner("reset", libvirtDomainName(vmid))
	if err != nil {
		return fmt.Errorf("virsh reset failed: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func libvirtSuspend(vmid int) error {
	out, err := virshRunner("suspend", libvirtDomainName(vmid))
	if err != nil {
		return fmt.Errorf("virsh suspend failed: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func libvirtResume(vmid int) error {
	out, err := virshRunner("resume", libvirtDomainName(vmid))
	if err != nil {
		return fmt.Errorf("virsh resume failed: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func parseLibvirtDomState(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "running":
		return "running"
	case "paused":
		return "paused"
	default:
		return "stopped"
	}
}

func libvirtState(vmid int) (status string, pid int) {
	domName := libvirtDomainName(vmid)
	out, err := virshRunner("domstate", domName)
	if err != nil {
		return "stopped", 0
	}
	st := parseLibvirtDomState(string(out))
	if st == "running" || st == "paused" {
		pidBytes, readErr := os.ReadFile(filepath.Join(libvirtPidDir, domName+".pid"))
		if readErr == nil {
			if p, parseErr := strconv.Atoi(strings.TrimSpace(string(pidBytes))); parseErr == nil && p > 0 {
				pid = p
			}
		}
	}
	return st, pid
}

func libvirtUndefine(vmid int) error {
	domName := libvirtDomainName(vmid)
	out, err := virshRunner("undefine", domName, "--nvram")
	if err != nil {
		msg := strings.ToLower(string(out))
		if strings.Contains(msg, "not found") || strings.Contains(msg, "failed to get domain") {
			return nil
		}
		// Fallback in case domain has no NVRAM or virsh rejects --nvram without pflash
		out2, err2 := virshRunner("undefine", domName)
		if err2 != nil {
			msg2 := strings.ToLower(string(out2))
			if strings.Contains(msg2, "not found") || strings.Contains(msg2, "failed to get domain") {
				return nil
			}
			return fmt.Errorf("virsh undefine failed: %s (%w)", strings.TrimSpace(string(out2)), err2)
		}
	}
	return nil
}

// MigrateRuntimeResult summarizes a native <-> libvirt runtime migration.
type MigrateRuntimeResult struct {
	Success         bool   `json:"success"`
	VMID            int    `json:"vmid"`
	FromRuntime     string `json:"fromRuntime"`
	ToRuntime       string `json:"toRuntime"`
	WasRunning      bool   `json:"wasRunning"`
	Restarted       bool   `json:"restarted"`
	NvramCopied     bool   `json:"nvramCopied"`
	AlreadyOnTarget bool   `json:"alreadyOnTarget,omitempty"`
	Message         string `json:"message"`
}

func copyNvramFile(src, dst string, chownLibvirt bool) (bool, error) {
	data, err := os.ReadFile(src)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("failed reading source NVRAM %s: %w", src, err)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return false, fmt.Errorf("failed creating NVRAM dir %s: %w", filepath.Dir(dst), err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".nvram-mig-*")
	if err != nil {
		return false, fmt.Errorf("failed creating temp NVRAM file: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return false, fmt.Errorf("failed writing temp NVRAM file: %w", err)
	}
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	if chownLibvirt && os.Geteuid() == 0 {
		if u, uErr := user.Lookup("libvirt-qemu"); uErr == nil {
			uid, _ := strconv.Atoi(u.Uid)
			gid, _ := strconv.Atoi(u.Gid)
			if uid > 0 && gid > 0 {
				_ = os.Chown(tmpPath, uid, gid)
			}
		}
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return false, fmt.Errorf("failed committing NVRAM %s: %w", dst, err)
	}
	return true, nil
}

func libvirtDefineOnly(spec CompiledVmSpec, defaultPool string) error {
	if err := validateLibvirtSupportedSpec(spec); err != nil {
		return err
	}
	if err := stageLibvirtBootAssets(spec, nil); err != nil {
		return err
	}
	xmlStr, err := BuildLibvirtDomainXML(spec, defaultPool)
	if err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp("", fmt.Sprintf("axonwall-vm-%d-*.xml", spec.VMID))
	if err != nil {
		return fmt.Errorf("failed to create temp domain XML: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	if _, err := tmpFile.WriteString(xmlStr); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Chmod(0600); err != nil {
		_ = tmpFile.Close()
		return err
	}
	_ = tmpFile.Close()

	if out, err := virshRunner("define", tmpPath); err != nil {
		return fmt.Errorf("virsh define failed: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func (m *VirtManager) waitTaskCompletion(upid string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		task, err := m.taskMgr.GetTask(upid)
		if err == nil && task != nil && task.Status != "running" {
			if task.ExitStatus != "OK" {
				return fmt.Errorf("task %s failed: %s", upid, task.ExitStatus)
			}
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for task %s", upid)
}

// MigrateVMRuntime migrates a registered VM between the native QEMU and libvirt runtimes.
// It fails closed on VM 100 and on unsupported features before stopping the VM, preserves OVMF NVRAM,
// updates persisted specs, and rolls back spec.Runtime if restarting on the target runtime fails.
func (m *VirtManager) MigrateVMRuntime(vmid int, targetRuntime string, restartIfRunning bool, userName string) (MigrateRuntimeResult, error) {
	target := strings.ToLower(strings.TrimSpace(targetRuntime))
	if target != "libvirt" && target != "native" {
		return MigrateRuntimeResult{}, fmt.Errorf("invalid targetRuntime %q (expected 'libvirt' or 'native')", targetRuntime)
	}

	m.mu.RLock()
	spec, exists := m.vmSpecs[vmid]
	defaultPool := m.defaultPool
	m.mu.RUnlock()
	if !exists {
		return MigrateRuntimeResult{}, fmt.Errorf("VM %d is not registered", vmid)
	}

	from := strings.ToLower(strings.TrimSpace(spec.Runtime))
	if from == "" {
		from = "native"
	}
	if from == target {
		return MigrateRuntimeResult{
			Success:         true,
			VMID:            vmid,
			FromRuntime:     from,
			ToRuntime:       target,
			AlreadyOnTarget: true,
			Message:         fmt.Sprintf("VM %d is already using %s runtime.", vmid, target),
		}, nil
	}

	if target == "libvirt" {
		if !m.isLibvirtPluginEnabled() {
			return MigrateRuntimeResult{}, fmt.Errorf("libvirt plugin is not enabled; enable the 'libvirt' plugin first")
		}
		if !libvirtAvailable() {
			return MigrateRuntimeResult{}, fmt.Errorf("libvirt runtime unavailable: virsh / qemu:///system is not reachable")
		}
		if err := validateLibvirtSupportedSpec(spec); err != nil {
			return MigrateRuntimeResult{}, err
		}
	}

	wasRunning := false
	if from == "libvirt" {
		st, _ := libvirtState(vmid)
		wasRunning = st == "running" || st == "paused"
	} else {
		pidFile := filepath.Join(virtPidDir, fmt.Sprintf("vm-%d.pid", vmid))
		if pid := readPidFile(pidFile); pid > 0 && isQemuProcessForVM(pid, vmid) {
			wasRunning = true
		} else if findQemuPidForVM(vmid) > 0 {
			wasRunning = true
		}
	}

	if wasRunning {
		stopUpid, err := m.StopVM(vmid, false, userName)
		if err != nil {
			return MigrateRuntimeResult{}, fmt.Errorf("failed to stop VM %d before runtime migration: %w", vmid, err)
		}
		if err := m.waitTaskCompletion(stopUpid, 20*time.Second); err != nil {
			return MigrateRuntimeResult{}, fmt.Errorf("VM %d did not stop cleanly before migration: %w", vmid, err)
		}
	}

	nvramCopied := false
	if inferSpecBios(spec) == "ovmf" {
		var copyErr error
		if target == "libvirt" {
			nvramCopied, copyErr = copyNvramFile(nativeNvramPath(vmid), libvirtNvramPath(vmid), true)
		} else {
			nvramCopied, copyErr = copyNvramFile(libvirtNvramPath(vmid), nativeNvramPath(vmid), false)
		}
		if copyErr != nil {
			return MigrateRuntimeResult{}, copyErr
		}
	}

	if from == "libvirt" && target == "native" && libvirtAvailable() {
		_ = libvirtUndefine(vmid)
	}

	m.mu.Lock()
	updated := m.vmSpecs[vmid]
	updated.Runtime = target
	m.vmSpecs[vmid] = updated
	m.savePersistedSpecsLocked()
	m.mu.Unlock()

	restarted := false
	if wasRunning && restartIfRunning {
		startUpid, startErr := m.StartVM(vmid, userName)
		if startErr == nil {
			startErr = m.waitTaskCompletion(startUpid, 25*time.Second)
		}
		if startErr != nil {
			m.mu.Lock()
			rolled := m.vmSpecs[vmid]
			rolled.Runtime = from
			m.vmSpecs[vmid] = rolled
			m.savePersistedSpecsLocked()
			m.mu.Unlock()
			return MigrateRuntimeResult{}, fmt.Errorf("failed to restart VM %d on %s runtime (rolled back to %s): %w", vmid, target, from, startErr)
		}
		restarted = true
	} else if target == "libvirt" {
		if defErr := libvirtDefineOnly(updated, defaultPool); defErr != nil {
			m.mu.Lock()
			rolled := m.vmSpecs[vmid]
			rolled.Runtime = from
			m.vmSpecs[vmid] = rolled
			m.savePersistedSpecsLocked()
			m.mu.Unlock()
			return MigrateRuntimeResult{}, fmt.Errorf("failed to define VM %d in libvirt (rolled back to %s): %w", vmid, from, defErr)
		}
	}

	return MigrateRuntimeResult{
		Success:     true,
		VMID:        vmid,
		FromRuntime: from,
		ToRuntime:   target,
		WasRunning:  wasRunning,
		Restarted:   restarted,
		NvramCopied: nvramCopied,
		Message:     fmt.Sprintf("Migrated VM %d runtime from %s to %s.", vmid, from, target),
	}, nil
}
