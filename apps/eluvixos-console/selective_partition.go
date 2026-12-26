package main

import (
	"fmt"
	"os"
	"sort"
	"strings"
)

// Selective-partition install: EluvixOS occupies explicitly named partitions
// on a disk that also holds other operating systems / data (dual-boot).
// The partition table and every non-target partition are preserved; only the
// target partitions are formatted. This file is the pure plan/validation
// layer shared by the TUI confirmation UX and (mirrored) by the
// axonwall-install shell engine's SELECTIVE_PARTITIONS=1 mode. Nothing here
// touches a block device.

// SelectiveRole is the EluvixOS role a target partition will be formatted for.
type SelectiveRole string

const (
	SelectiveRoleRootA SelectiveRole = "root_a"
	SelectiveRoleRootB SelectiveRole = "root_b"
	SelectiveRoleData  SelectiveRole = "data"
	SelectiveRoleLogs  SelectiveRole = "logs"
	SelectiveRoleZFS   SelectiveRole = "zfs"
	SelectiveRoleESP   SelectiveRole = "esp" // create-mode ESP only; reuse-mode ESP is never a target
)

// SelectiveESPMode decides how the EFI System Partition is handled.
type SelectiveESPMode string

const (
	// SelectiveESPReuse: install into EFI/axonwall/ on the existing ESP.
	// The ESP is never formatted and EFI/BOOT/BOOTX64.EFI is never replaced,
	// so Windows Boot Manager and other entries keep working.
	SelectiveESPReuse SelectiveESPMode = "reuse"
	// SelectiveESPCreate: format a dedicated pre-created AXON_EFI partition.
	SelectiveESPCreate SelectiveESPMode = "create"
)

// ExistingPartition is one partition already present on the target disk.
type ExistingPartition struct {
	Path        string // e.g. /dev/sdb13
	SizeMB      int
	PartType    string // lowercase GPT type GUID or MBR hex type
	FSType      string // blkid TYPE, lowercase; "" if unformatted
	Label       string // filesystem label
	PartLabel   string // GPT partition name
	Mountpoints []string
}

// SelectiveTarget binds one existing partition to an EluvixOS role. Every
// target partition is erased (formatted) by the install.
type SelectiveTarget struct {
	Role SelectiveRole
	Path string
}

// SelectivePlan is a complete selective-partition install plan for one disk.
type SelectivePlan struct {
	Disk         string // whole-disk device, e.g. /dev/sdb; never erased
	InstallMode  string // "ab", "rolling", "zbm", "btrfs"
	ESPMode      SelectiveESPMode
	ESPPartition string // existing ESP (reuse) or AXON_EFI partition (create)
	Targets      []SelectiveTarget
	Existing     []ExistingPartition // every partition on Disk, for preserve listing + validation
	// AllowUnlabeled permits targets without the axon_* label for their role.
	// Default false: the label is the operator's explicit pre-selection.
	AllowUnlabeled bool
}

// GPT partition type GUIDs that must never be erased by a selective install.
var selectiveProtectedPartTypes = map[string]string{
	"c12a7328-f81f-11d2-ba4b-00a0c93ec93b": "EFI System Partition",
	"e3c9e316-0b5c-4db8-817d-f92df00215ae": "Microsoft Reserved Partition",
	"de94bba4-06d1-4d40-a16a-bfd50179d6ac": "Windows Recovery Environment",
	"0xef":                                 "EFI System Partition",
}

// Filesystem signatures that must never be erased without the axon_* label
// proving the operator pre-selected the partition for EluvixOS.
var selectiveProtectedFSTypes = map[string]bool{
	"ntfs": true, "bitlocker": true, "crypto_luks": true,
	"lvm2_member": true, "linux_raid_member": true,
	"apfs": true, "hfsplus": true, "vmfs_volume_member": true,
}

// roleLabels are the accepted filesystem/partition labels per role.
var selectiveRoleLabels = map[SelectiveRole][]string{
	SelectiveRoleRootA: {"axon_root_a", "axon_root"},
	SelectiveRoleRootB: {"axon_root_b"},
	SelectiveRoleData:  {"axon_data"},
	SelectiveRoleLogs:  {"axon_logs"},
	SelectiveRoleZFS:   {"axon_zfs", "axon_zfs_1", "axon_btrfs", "axon_btrfs_1"},
	SelectiveRoleESP:   {"axon_efi", "axonwall_esp", "axon_esp"},
}

// selectiveMinSizeMB is the minimum viable size per role.
var selectiveMinSizeMB = map[SelectiveRole]int{
	SelectiveRoleRootA: 2048,
	SelectiveRoleRootB: 2048,
	SelectiveRoleData:  2048,
	SelectiveRoleLogs:  512,
	SelectiveRoleZFS:   4096,
	SelectiveRoleESP:   256,
}

func selectiveLabelMatches(role SelectiveRole, p ExistingPartition) bool {
	for _, want := range selectiveRoleLabels[role] {
		if strings.EqualFold(p.Label, want) || strings.EqualFold(p.PartLabel, want) {
			return true
		}
		if role == SelectiveRoleZFS && (strings.HasPrefix(strings.ToLower(p.Label), "axon_zfs") ||
			strings.HasPrefix(strings.ToLower(p.PartLabel), "axon_zfs")) {
			return true
		}
	}
	return false
}

// ValidateSelectivePlan checks a plan against the disk's existing partitions.
// It returns every problem found (not just the first) so the operator can fix
// the layout in one pass. An empty result means the plan is safe to confirm.
func ValidateSelectivePlan(plan SelectivePlan) []string {
	var problems []string
	if plan.Disk == "" {
		return []string{"no target disk selected"}
	}
	byPath := make(map[string]ExistingPartition, len(plan.Existing))
	for _, p := range plan.Existing {
		byPath[p.Path] = p
	}
	if plan.ESPMode != SelectiveESPReuse && plan.ESPMode != SelectiveESPCreate {
		problems = append(problems, fmt.Sprintf("ESP mode %q is not reuse or create", plan.ESPMode))
	}
	esp, espKnown := byPath[plan.ESPPartition]
	switch {
	case plan.ESPPartition == "":
		problems = append(problems, "no ESP partition selected")
	case plan.ESPPartition == plan.Disk:
		problems = append(problems, "ESP partition is the whole disk")
	case !isPartitionOfDisk(plan.ESPPartition, plan.Disk):
		problems = append(problems, fmt.Sprintf("ESP partition %s is not on %s", plan.ESPPartition, plan.Disk))
	case !espKnown:
		problems = append(problems, fmt.Sprintf("ESP partition %s not found on %s", plan.ESPPartition, plan.Disk))
	case plan.ESPMode == SelectiveESPReuse:
		if !strings.EqualFold(esp.PartType, "c12a7328-f81f-11d2-ba4b-00a0c93ec93b") &&
			esp.PartType != "0xef" && !strings.EqualFold(esp.FSType, "vfat") {
			problems = append(problems, fmt.Sprintf("reuse ESP %s is not an EFI System Partition (type=%q fs=%q)", esp.Path, esp.PartType, esp.FSType))
		}
		if esp.SizeMB > 0 && esp.SizeMB < 100 {
			problems = append(problems, fmt.Sprintf("reuse ESP %s is %d MiB; EluvixOS needs >=100 MiB free on the ESP", esp.Path, esp.SizeMB))
		}
	case plan.ESPMode == SelectiveESPCreate:
		if !selectiveLabelMatches(SelectiveRoleESP, esp) {
			problems = append(problems, fmt.Sprintf("create ESP %s must be labeled AXON_EFI (refusing to format an unlabeled ESP)", esp.Path))
		}
	}

	seenPath := map[string]SelectiveRole{}
	seenRole := map[SelectiveRole]string{}
	for _, t := range plan.Targets {
		if prev, dup := seenPath[t.Path]; dup {
			problems = append(problems, fmt.Sprintf("partition %s assigned to both %s and %s", t.Path, prev, t.Role))
			continue
		}
		seenPath[t.Path] = t.Role
		if prev, dup := seenRole[t.Role]; dup {
			problems = append(problems, fmt.Sprintf("role %s assigned to both %s and %s", t.Role, prev, t.Path))
		}
		seenRole[t.Role] = t.Path
		if _, ok := selectiveMinSizeMB[t.Role]; !ok {
			problems = append(problems, fmt.Sprintf("unknown selective role %q", t.Role))
			continue
		}
		if t.Path == plan.Disk {
			problems = append(problems, fmt.Sprintf("target %s is the whole disk; selective install only erases partitions", t.Path))
			continue
		}
		if !isPartitionOfDisk(t.Path, plan.Disk) {
			problems = append(problems, fmt.Sprintf("target %s is not a partition of %s", t.Path, plan.Disk))
			continue
		}
		if t.Path == plan.ESPPartition && plan.ESPMode == SelectiveESPReuse {
			problems = append(problems, fmt.Sprintf("target %s is the reused ESP; it must never be erased", t.Path))
			continue
		}
		p, known := byPath[t.Path]
		if !known {
			problems = append(problems, fmt.Sprintf("target %s not found among existing partitions of %s", t.Path, plan.Disk))
			continue
		}
		if len(p.Mountpoints) > 0 {
			problems = append(problems, fmt.Sprintf("target %s is mounted at %s; refusing", t.Path, strings.Join(p.Mountpoints, ",")))
		}
		if what, protected := selectiveProtectedPartTypes[strings.ToLower(p.PartType)]; protected &&
			!(t.Role == SelectiveRoleESP && plan.ESPMode == SelectiveESPCreate) {
			problems = append(problems, fmt.Sprintf("target %s is a %s; refusing to erase it", t.Path, what))
		}
		labeled := selectiveLabelMatches(t.Role, p)
		if selectiveProtectedFSTypes[strings.ToLower(p.FSType)] && !labeled {
			problems = append(problems, fmt.Sprintf("target %s holds %s; refusing to erase a protected filesystem without an axon_* label", t.Path, p.FSType))
		}
		if strings.EqualFold(p.FSType, "zfs_member") && !(t.Role == SelectiveRoleZFS && labeled) {
			problems = append(problems, fmt.Sprintf("target %s is a ZFS pool member; refusing (label it axon_zfs_1 and assign the zfs role to reuse it)", t.Path))
		}
		if !labeled && !plan.AllowUnlabeled {
			problems = append(problems, fmt.Sprintf("target %s (%s) is not labeled %s; pre-label it or explicitly allow unlabeled targets",
				t.Path, t.Role, strings.Join(selectiveRoleLabels[t.Role], "/")))
		}
		if min := selectiveMinSizeMB[t.Role]; p.SizeMB > 0 && p.SizeMB < min {
			problems = append(problems, fmt.Sprintf("target %s (%s) is %d MiB; minimum is %d MiB", t.Path, t.Role, p.SizeMB, min))
		}
	}

	// Required roles per install mode.
	required := map[string][]SelectiveRole{
		"ab":      {SelectiveRoleRootA, SelectiveRoleRootB, SelectiveRoleData},
		"rolling": {SelectiveRoleRootA, SelectiveRoleData},
		"zbm":     {SelectiveRoleZFS},
		"btrfs":   {SelectiveRoleZFS},
	}
	req, knownMode := required[plan.InstallMode]
	if !knownMode {
		problems = append(problems, fmt.Sprintf("install mode %q does not support selective partitions (ab, rolling, zbm, btrfs)", plan.InstallMode))
	}
	for _, role := range req {
		if _, ok := seenRole[role]; !ok {
			problems = append(problems, fmt.Sprintf("mode %s requires a %s target partition", plan.InstallMode, role))
		}
	}
	if plan.ESPMode == SelectiveESPCreate {
		if _, ok := seenRole[SelectiveRoleESP]; !ok {
			problems = append(problems, "ESP create mode requires an esp target partition")
		}
	}
	return problems
}

// SelectiveErasePaths returns the sorted list of partitions the plan erases.
func SelectiveErasePaths(plan SelectivePlan) []string {
	paths := make([]string, 0, len(plan.Targets))
	for _, t := range plan.Targets {
		paths = append(paths, t.Path)
	}
	sort.Strings(paths)
	return paths
}

// SelectiveConfirmPhrase is the exact phrase the operator must type. It names
// every partition that will be erased, so a stale or partial confirmation
// can never authorize a different (larger) erase set.
func SelectiveConfirmPhrase(plan SelectivePlan) string {
	return "ERASE " + strings.Join(SelectiveErasePaths(plan), " ")
}

// SelectiveConfirmMatches reports whether typed input exactly authorizes plan.
func SelectiveConfirmMatches(plan SelectivePlan, typed string) bool {
	return strings.TrimSpace(typed) == SelectiveConfirmPhrase(plan)
}

// RenderSelectivePlan is the dry-run output: exactly what is erased, what is
// preserved, and what happens to the bootloader. No writes are implied.
func RenderSelectivePlan(plan SelectivePlan) string {
	byPath := make(map[string]ExistingPartition, len(plan.Existing))
	for _, p := range plan.Existing {
		byPath[p.Path] = p
	}
	roleOf := make(map[string]SelectiveRole, len(plan.Targets))
	for _, t := range plan.Targets {
		roleOf[t.Path] = t.Role
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Selective-partition install plan for %s (mode %s)\n", plan.Disk, plan.InstallMode)
	b.WriteString("Partition table: PRESERVED (no mklabel, no wipefs, no MBR boot code)\n")
	b.WriteString("ERASE (format) only:\n")
	for _, path := range SelectiveErasePaths(plan) {
		p := byPath[path]
		fmt.Fprintf(&b, "  %s  role=%s size=%dMiB current fs=%q label=%q\n", path, roleOf[path], p.SizeMB, p.FSType, p.Label)
	}
	b.WriteString("PRESERVE untouched:\n")
	preserved := 0
	for _, p := range plan.Existing {
		if _, erased := roleOf[p.Path]; erased {
			continue
		}
		preserved++
		note := ""
		if p.Path == plan.ESPPartition && plan.ESPMode == SelectiveESPReuse {
			note = " (ESP reused: adds EFI/axonwall/ only, BOOTX64.EFI and other OS entries untouched)"
		}
		fmt.Fprintf(&b, "  %s  size=%dMiB fs=%q label=%q partlabel=%q%s\n", p.Path, p.SizeMB, p.FSType, p.Label, p.PartLabel, note)
	}
	if preserved == 0 {
		b.WriteString("  (none)\n")
	}
	if plan.ESPMode == SelectiveESPReuse {
		fmt.Fprintf(&b, "Bootloader: GRUB into EFI/axonwall/ on %s (--bootloader-id=axonwall, no --removable), new UEFI entry \"EluvixOS\"; existing entries (Windows etc.) preserved; Windows chainload entry added if bootmgfw.efi is present.\n", plan.ESPPartition)
	} else {
		fmt.Fprintf(&b, "Bootloader: dedicated ESP %s formatted AXON_EFI; new UEFI entry \"EluvixOS\"; other disks'/partitions' entries preserved.\n", plan.ESPPartition)
	}
	fmt.Fprintf(&b, "Confirmation required, exactly: %s\n", SelectiveConfirmPhrase(plan))
	return b.String()
}

// SelectivePlanFromLabels builds a plan from pre-labeled axon_* partitions
// (the pre-partitioned workflow). espPartition is the operator-chosen ESP to
// reuse; pass "" with ESPMode create to use an AXON_EFI-labeled partition.
func SelectivePlanFromLabels(disk, installMode string, espMode SelectiveESPMode, espPartition string, existing []ExistingPartition) SelectivePlan {
	plan := SelectivePlan{Disk: disk, InstallMode: installMode, ESPMode: espMode, ESPPartition: espPartition, Existing: existing}
	roleOrder := []SelectiveRole{SelectiveRoleRootA, SelectiveRoleRootB, SelectiveRoleData, SelectiveRoleLogs, SelectiveRoleZFS, SelectiveRoleESP}
	claimed := map[string]bool{}
	for _, role := range roleOrder {
		if role == SelectiveRoleESP && espMode != SelectiveESPCreate {
			continue
		}
		for _, p := range existing {
			if claimed[p.Path] || !isPartitionOfDisk(p.Path, disk) {
				continue
			}
			if selectiveLabelMatches(role, p) {
				plan.Targets = append(plan.Targets, SelectiveTarget{Role: role, Path: p.Path})
				claimed[p.Path] = true
				if role == SelectiveRoleESP && plan.ESPPartition == "" {
					plan.ESPPartition = p.Path
				}
				break
			}
		}
	}
	return plan
}

// EnumerateExistingPartitions lists a disk's partitions from sysfs + blkid +
// /proc/mounts for selective-plan discovery. Read-only.
func EnumerateExistingPartitions(disk string) []ExistingPartition {
	base := disk[strings.LastIndex(disk, "/")+1:]
	entries, err := os.ReadDir("/sys/block/" + base)
	if err != nil {
		return nil
	}
	blkid := collectBlkidMap()
	// util-linux blkid never emits PARTTYPE, so ESP-type detection from
	// blkid alone fails on real hardware. Merge GPT/MBR partition types
	// (and GPT names) from the raw partition-table parser instead.
	rawTypes := map[string]PartitionProbe{}
	if f, err := os.Open(disk); err == nil {
		buf := make([]byte, 256*1024)
		n, _ := f.Read(buf)
		f.Close()
		for _, rp := range inspectRawDiskHeader(disk, buf[:n]).Partitions {
			rawTypes[rp.Path] = rp
		}
	}
	mounts := map[string][]string{}
	if data, err := os.ReadFile("/proc/mounts"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) >= 2 {
				mounts[f[0]] = append(mounts[f[0]], f[1])
			}
		}
	}
	var out []ExistingPartition
	for _, e := range entries {
		name := e.Name()
		if !isPartitionOfDisk("/dev/"+name, disk) {
			continue
		}
		p := ExistingPartition{Path: "/dev/" + name, Mountpoints: mounts["/dev/"+name]}
		if raw, err := os.ReadFile("/sys/block/" + base + "/" + name + "/size"); err == nil {
			var sectors int64
			fmt.Sscanf(strings.TrimSpace(string(raw)), "%d", &sectors)
			p.SizeMB = int(sectors * 512 / 1048576)
		}
		if kv := blkid[p.Path]; kv != nil {
			p.FSType = strings.ToLower(kv["TYPE"])
			p.Label = kv["LABEL"]
			p.PartLabel = kv["PARTLABEL"]
			p.PartType = strings.ToLower(kv["PARTTYPE"])
		}
		if rp, ok := rawTypes[p.Path]; ok {
			if p.PartType == "" {
				p.PartType = strings.ToLower(rp.PartType)
			}
			if p.PartLabel == "" {
				p.PartLabel = rp.PartLabel
			}
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// DiscoverSelectivePlan builds a reuse-ESP plan from pre-labeled axon_*
// partitions on disk: the first ESP-type partition is reused (never
// formatted). Returns the plan and validation problems (empty = usable).
func DiscoverSelectivePlan(disk, installMode string) (SelectivePlan, []string) {
	existing := EnumerateExistingPartitions(disk)
	esp := pickSelectiveESP(existing)
	plan := SelectivePlanFromLabels(disk, installMode, SelectiveESPReuse, esp, existing)
	return plan, ValidateSelectivePlan(plan)
}

// pickSelectiveESP finds the ESP to reuse: GPT/MBR ESP partition type
// first, then an AXON_EFI/axon_esp-labeled vfat partition (pre-created
// dedicated ESP whose type GUID may be unreadable).
func pickSelectiveESP(existing []ExistingPartition) string {
	for _, p := range existing {
		if strings.EqualFold(p.PartType, "c12a7328-f81f-11d2-ba4b-00a0c93ec93b") || p.PartType == "0xef" {
			return p.Path
		}
	}
	for _, p := range existing {
		if strings.EqualFold(p.FSType, "vfat") && selectiveLabelMatches(SelectiveRoleESP, p) {
			return p.Path
		}
	}
	return ""
}
