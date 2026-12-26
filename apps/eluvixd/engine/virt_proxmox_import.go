package engine

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

type ProxmoxDiskPlan struct {
	Key    string `json:"key"`
	Bus    string `json:"bus"`
	SizeGb int    `json:"sizeGb"`
	Raw    string `json:"raw"`
}

type ProxmoxNicPlan struct {
	Key     string `json:"key"`
	Model   string `json:"model"`
	Mac     string `json:"mac,omitempty"`
	Bridge  string `json:"bridge"`
	VlanTag int    `json:"vlanTag,omitempty"`
}

type ProxmoxVmImportPlan struct {
	Name       string            `json:"name"`
	Cores      int               `json:"cores"`
	Sockets    int               `json:"sockets"`
	MemoryMb   int               `json:"memoryMb"`
	Bios       string            `json:"bios"` // "seabios" or "ovmf"
	CpuType    string            `json:"cpuType"`
	OsType     string            `json:"osType,omitempty"`
	Agent      bool              `json:"agent"`
	Autostart  bool              `json:"autostart"`
	Nics       []ProxmoxNicPlan  `json:"nics"`
	Disks      []ProxmoxDiskPlan `json:"disks"`
}

type ProxmoxImportRequest struct {
	VMID     int    `json:"vmid"`
	Name     string `json:"name,omitempty"`
	Pool     string `json:"pool,omitempty"`
	QmConf   string `json:"qmConf"`
	DiskPath string `json:"diskPath,omitempty"` // optional .qcow2 / .raw / .vmdk / .vma / .vma.zst under allowed dirs
	DryRun   bool   `json:"dryRun"`
}

type ProxmoxImportResult struct {
	Success bool                 `json:"success"`
	DryRun  bool                 `json:"dryRun"`
	Plan    *ProxmoxVmImportPlan `json:"plan"`
	Spec    CompiledVmSpec       `json:"spec"`
	Message string               `json:"message"`
}

var (
	pveDiskSizeRe = regexp.MustCompile(`(?i)\bsize=(\d+(?:\.\d+)?)\s*([KMGT]?)\b`)
	pveNameRe     = regexp.MustCompile(`[^a-zA-Z0-9_.-]+`)
)

func parsePveSizeGb(spec string) int {
	m := pveDiskSizeRe.FindStringSubmatch(spec)
	if len(m) != 3 {
		return 32
	}
	val, err := strconv.ParseFloat(m[1], 64)
	if err != nil || val <= 0 {
		return 32
	}
	unit := strings.ToUpper(m[2])
	var gb float64
	switch unit {
	case "T":
		gb = val * 1024
	case "G", "":
		gb = val
	case "M":
		gb = val / 1024.0
	case "K":
		gb = val / (1024.0 * 1024.0)
	}
	res := int(gb + 0.999)
	if res < 1 {
		return 1
	}
	return res
}

// ParseProxmoxQmConf parses a Proxmox `/etc/pve/qemu-server/<vmid>.conf` text
// into an EluvixOS import plan. Handles CPU, memory, OVMF/SeaBIOS, agent, onboot,
// NIC models/MACs/bridges/VLAN tags, and SCSI/VirtIO/SATA/IDE disks.
func ParseProxmoxQmConf(raw string) (*ProxmoxVmImportPlan, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("empty Proxmox qm.conf content")
	}
	plan := &ProxmoxVmImportPlan{
		Cores:    2,
		Sockets:  1,
		MemoryMb: 2048,
		Bios:     "seabios",
		CpuType:  "host",
	}

	inSnapshotSection := false
	for _, rawLine := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			// Snapshot sections ([snapname]) follow the active config in Proxmox .conf files.
			inSnapshotSection = true
			continue
		}
		if inSnapshotSection {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:colon]))
		val := strings.TrimSpace(line[colon+1:])

		switch {
		case key == "name":
			plan.Name = pveNameRe.ReplaceAllString(val, "-")
		case key == "cores":
			if n, err := strconv.Atoi(val); err == nil && n > 0 {
				plan.Cores = n
			}
		case key == "sockets":
			if n, err := strconv.Atoi(val); err == nil && n > 0 {
				plan.Sockets = n
			}
		case key == "memory":
			if n, err := strconv.Atoi(val); err == nil && n >= 128 {
				plan.MemoryMb = n
			}
		case key == "bios":
			if strings.EqualFold(val, "ovmf") {
				plan.Bios = "ovmf"
			} else {
				plan.Bios = "seabios"
			}
		case key == "cpu":
			plan.CpuType = strings.SplitN(val, ",", 2)[0]
		case key == "ostype":
			plan.OsType = val
		case key == "agent":
			plan.Agent = strings.HasPrefix(val, "1") || strings.EqualFold(val, "enabled=1")
		case key == "onboot":
			plan.Autostart = val == "1" || strings.EqualFold(val, "true")
		case strings.HasPrefix(key, "net"):
			nic := ProxmoxNicPlan{Key: key, Model: "virtio", Bridge: "vmbr0"}
			for _, part := range strings.Split(val, ",") {
				kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
				if len(kv) != 2 {
					continue
				}
				k := strings.ToLower(strings.TrimSpace(kv[0]))
				v := strings.TrimSpace(kv[1])
				switch k {
				case "virtio", "e1000", "e1000e", "vmxnet3", "rtl8139":
					nic.Model = k
					nic.Mac = strings.ToLower(v)
				case "bridge":
					nic.Bridge = v
				case "tag":
					if tag, err := strconv.Atoi(v); err == nil && tag > 0 && tag < 4095 {
						nic.VlanTag = tag
					}
				}
			}
			plan.Nics = append(plan.Nics, nic)
		case strings.HasPrefix(key, "scsi") || strings.HasPrefix(key, "virtio") || strings.HasPrefix(key, "sata") || strings.HasPrefix(key, "ide"):
			if key == "scsihw" || strings.Contains(strings.ToLower(val), "media=cdrom") || strings.Contains(val, "none,") {
				continue
			}
			bus := "virtio-scsi"
			if strings.HasPrefix(key, "virtio") {
				bus = "virtio-blk"
			} else if strings.HasPrefix(key, "sata") {
				bus = "sata"
			} else if strings.HasPrefix(key, "ide") {
				bus = "ide"
			}
			plan.Disks = append(plan.Disks, ProxmoxDiskPlan{
				Key:    key,
				Bus:    bus,
				SizeGb: parsePveSizeGb(val),
				Raw:    val,
			})
		}
	}
	if plan.Name == "" {
		plan.Name = "imported-pve-vm"
	}
	return plan, nil
}

func isAllowedProxmoxDiskSource(path string) (string, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" || !filepath.IsAbs(trimmed) || strings.Contains(trimmed, "..") {
		return "", fmt.Errorf("diskPath %q must be a clean absolute path without '..'", path)
	}
	resolved, err := resolvePathWithExistingAncestor(trimmed)
	if err != nil {
		return "", err
	}
	allowed := []string{"/var/lib/eluvixos/isos/", "/var/lib/eluvixos/backups/", virtMntRoot + "/"}
	for _, prefix := range allowed {
		if pathMatchesResolvedPrefix(resolved, prefix) {
			return resolved, nil
		}
	}
	return "", fmt.Errorf("diskPath %q is outside permitted directories (/var/lib/eluvixos/isos, /var/lib/eluvixos/backups, /mnt)", path)
}

// ImportProxmoxVM converts a Proxmox qm.conf (and optional disk image) into a
// registered EluvixOS CompiledVmSpec, supporting dry-run preview.
func (m *VirtManager) ImportProxmoxVM(req ProxmoxImportRequest, user string) (*ProxmoxImportResult, error) {
	if req.VMID < 100 || req.VMID > 99999 {
		return nil, fmt.Errorf("invalid vmid %d: must be between 100 and 99999", req.VMID)
	}
	pool := strings.TrimSpace(req.Pool)
	if pool == "" {
		pool = m.getDefaultPool()
	}
	if !validZfsPoolName(pool) {
		return nil, fmt.Errorf("invalid ZFS pool name %q", pool)
	}
	plan, err := ParseProxmoxQmConf(req.QmConf)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Name) != "" {
		plan.Name = pveNameRe.ReplaceAllString(strings.TrimSpace(req.Name), "-")
	}

	var validatedDiskPath string
	if strings.TrimSpace(req.DiskPath) != "" {
		validatedDiskPath, err = isAllowedProxmoxDiskSource(req.DiskPath)
		if err != nil {
			return nil, err
		}
	}

	disks := make([]VmDisk, 0, max(1, len(plan.Disks)))
	if len(plan.Disks) == 0 {
		zvol := fmt.Sprintf("%s/vm-%d-disk-0", pool, req.VMID)
		disks = append(disks, VmDisk{Name: "disk-0", Pool: pool, SizeGb: 32, Bus: "virtio-scsi", Zvol: zvol, ResolvedZvol: zvol})
	} else {
		for idx, d := range plan.Disks {
			zvol := fmt.Sprintf("%s/vm-%d-disk-%d", pool, req.VMID, idx)
			disks = append(disks, VmDisk{
				Name:         fmt.Sprintf("disk-%d", idx),
				Pool:         pool,
				SizeGb:       d.SizeGb,
				Bus:          d.Bus,
				Zvol:         zvol,
				ResolvedZvol: zvol,
			})
		}
	}

	nics := make([]CompiledVmNicSpec, 0, len(plan.Nics))
	bridges := make(map[string]string, len(plan.Nics))
	vlanTags := make(map[string]int, len(plan.Nics))
	for idx, n := range plan.Nics {
		tap := fmt.Sprintf("tap%di%d", req.VMID, idx)
		nics = append(nics, CompiledVmNicSpec{
			ID:          n.Key,
			Bridge:      n.Bridge,
			VlanTag:     n.VlanTag,
			TapName:     tap,
			Model:       n.Model,
			Mac:         n.Mac,
			ResolvedMac: n.Mac,
		})
		bridges[tap] = n.Bridge
		if n.VlanTag > 0 {
			vlanTags[tap] = n.VlanTag
		}
	}

	bios := "seabios"
	if plan.Bios == "ovmf" {
		bios = "uefi"
	}

	spec := CompiledVmSpec{
		VMID:        req.VMID,
		Name:        plan.Name,
		Runtime:     "native",
		Binary:      "/usr/bin/qemu-system-x86_64",
		Cores:       plan.Cores,
		Sockets:     plan.Sockets,
		CpuType:     plan.CpuType,
		MemoryMb:    plan.MemoryMb,
		Bios:        bios,
		Agent:       plan.Agent,
		Autostart:   plan.Autostart,
		Disks:       disks,
		Nics:        nics,
		Bridges:     bridges,
		VlanTags:    vlanTags,
		HaRestartPolicy: "none",
	}

	if req.DryRun {
		return &ProxmoxImportResult{
			Success: true,
			DryRun:  true,
			Plan:    plan,
			Spec:    spec,
			Message: fmt.Sprintf("Dry-run parsed Proxmox VM %q (%d cores, %d MiB RAM, %d disks, %d NICs)", plan.Name, plan.Cores, plan.MemoryMb, len(disks), len(nics)),
		}, nil
	}

	if validatedDiskPath != "" && len(disks) > 0 {
		if err := verifyRegularNoFollowFile(validatedDiskPath); err != nil {
			return nil, fmt.Errorf("source disk %q rejected: %w", validatedDiskPath, err)
		}
		targetZvol := disks[0].Zvol
		zvolDev := "/dev/zvol/" + targetZvol
		sizeArg := fmt.Sprintf("%dG", disks[0].SizeGb)
		lower := strings.ToLower(validatedDiskPath)
		var expectedFmt string
		switch {
		case strings.HasSuffix(lower, ".raw") || strings.HasSuffix(lower, ".img"):
			expectedFmt = "raw"
		case strings.HasSuffix(lower, ".qcow2"):
			expectedFmt = "qcow2"
		case strings.HasSuffix(lower, ".vmdk"):
			expectedFmt = "vmdk"
		}
		if expectedFmt == "qcow2" || expectedFmt == "vmdk" {
			if err := validateQemuImageMetadata(validatedDiskPath, expectedFmt); err != nil {
				return nil, err
			}
		}
		if out, err := exec.Command("zfs", "create", "-s", "-V", sizeArg, targetZvol).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("zfs create %s failed: %v (%s)", targetZvol, err, strings.TrimSpace(string(out)))
		}
		switch {
		case expectedFmt != "":
			if out, err := exec.Command("qemu-img", "convert", "-f", expectedFmt, "-O", "raw", validatedDiskPath, zvolDev).CombinedOutput(); err != nil {
				return nil, fmt.Errorf("qemu-img convert failed: %v (%s)", err, strings.TrimSpace(string(out)))
			}
		case strings.HasSuffix(lower, ".vma.zst") || strings.HasSuffix(lower, ".vma"):
			extractDir, err := os.MkdirTemp("", fmt.Sprintf("pve-extract-%d-*", req.VMID))
			if err != nil {
				return nil, err
			}
			defer os.RemoveAll(extractDir)
			vmaPath := validatedDiskPath
			if strings.HasSuffix(lower, ".vma.zst") {
				vmaPath = filepath.Join(extractDir, "archive.vma")
				if out, err := exec.Command("zstd", "-dc", validatedDiskPath, "-o", vmaPath).CombinedOutput(); err != nil {
					return nil, fmt.Errorf("zstd decompress failed: %v (%s)", err, strings.TrimSpace(string(out)))
				}
			}
			if out, err := exec.Command("vma", "extract", vmaPath, extractDir).CombinedOutput(); err != nil {
				return nil, fmt.Errorf("vma extract failed: %v (%s)", err, strings.TrimSpace(string(out)))
			}
			if vmaPath != validatedDiskPath {
				_ = os.Remove(vmaPath)
			}
			extractedRaw, _ := filepath.Glob(filepath.Join(extractDir, "*.raw"))
			if len(extractedRaw) == 0 {
				return nil, fmt.Errorf("vma extract produced no .raw disk image in %s", extractDir)
			}
			if err := verifyRegularNoFollowFile(extractedRaw[0]); err != nil {
				return nil, fmt.Errorf("extracted vma disk %q rejected: %w", extractedRaw[0], err)
			}
			if out, err := exec.Command("qemu-img", "convert", "-f", "raw", "-O", "raw", extractedRaw[0], zvolDev).CombinedOutput(); err != nil {
				return nil, fmt.Errorf("qemu-img convert extracted vma disk failed: %v (%s)", err, strings.TrimSpace(string(out)))
			}
		}
	}

	if err := m.RegisterVMSpec(spec); err != nil {
		return nil, err
	}
	return &ProxmoxImportResult{
		Success: true,
		DryRun:  false,
		Plan:    plan,
		Spec:    spec,
		Message: fmt.Sprintf("Imported Proxmox VM %d (%s) into pool %s", spec.VMID, spec.Name, pool),
	}, nil
}

type qemuImgInfo struct {
	Format              string `json:"format"`
	BackingFilename     string `json:"backing-filename"`
	FullBackingFilename string `json:"full-backing-filename"`
	FormatSpecific      struct {
		Data struct {
			DataFile string `json:"data-file"`
			Extents  []any  `json:"extents"`
		} `json:"data"`
	} `json:"format-specific"`
	Children []struct {
		Info struct {
			Filename string `json:"filename"`
		} `json:"info"`
	} `json:"children"`
}

func verifyRegularNoFollowFile(path string) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("expected regular file")
	}
	return nil
}

func validateQemuImageMetadata(srcPath, expectedFormat string) error {
	out, err := exec.Command("qemu-img", "info", "--output=json", srcPath).Output()
	if err != nil {
		return fmt.Errorf("qemu-img info failed for %q: %w", srcPath, err)
	}
	var info qemuImgInfo
	if err := json.Unmarshal(out, &info); err != nil {
		return fmt.Errorf("parse qemu-img info JSON: %w", err)
	}
	if info.Format != expectedFormat {
		return fmt.Errorf("disk image format mismatch: got %q, expected %q", info.Format, expectedFormat)
	}
	if info.BackingFilename != "" || info.FullBackingFilename != "" {
		return fmt.Errorf("refusing disk image with backing file %q", info.BackingFilename)
	}
	if info.FormatSpecific.Data.DataFile != "" {
		return fmt.Errorf("refusing disk image with external data-file %q", info.FormatSpecific.Data.DataFile)
	}
	if len(info.FormatSpecific.Data.Extents) > 0 {
		return fmt.Errorf("refusing vmdk descriptor with external extents")
	}
	cleanSrc := filepath.Clean(srcPath)
	for _, child := range info.Children {
		if child.Info.Filename != "" && filepath.Clean(child.Info.Filename) != cleanSrc {
			return fmt.Errorf("refusing disk image referencing external path %q", child.Info.Filename)
		}
	}
	return nil
}
