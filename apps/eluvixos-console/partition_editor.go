package main

import (
	"bufio"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const largeDiskThresholdMB = 131072 // 128 GiB

// CustomPartitionEntry represents one editable GPT partition in the interactive partition editor.
type CustomPartitionEntry struct {
	Number     int
	Role       string // "bios", "esp", "swap", "zroot", "btrfs", "root_a", "root_b", "logs", "data", "tank", "extra"
	Label      string
	FSType     string // "bios_grub", "vfat", "swap", "zfs", "btrfs", "ext4", "xfs", "raw"
	MountPoint string // "/boot/efi", "/", "/var/log", "/mnt/tank", "/srv", or ""
	SizeMB     int    // fixed size in MiB (ignored when Remainder is true)
	Remainder  bool   // true when partition consumes all remaining space on disk
}

var (
	safePartLabelRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)
	safeMountPathRe = regexp.MustCompile(`^/[A-Za-z0-9/_.-]{0,120}$`)
)

func normalizeTailPoolMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "zfs", "zfs-pool", "tank":
		return "zfs-pool"
	case "btrfs", "btrfs-data":
		return "btrfs-data"
	case "ext4", "ext4-data":
		return "ext4-data"
	case "xfs", "xfs-data":
		return "xfs-data"
	case "raw", "raw-partition":
		return "raw-partition"
	case "none", "unallocated", "off":
		return "unallocated"
	default:
		return "zfs-pool"
	}
}

func tailPoolModeDisplay(mode string) string {
	switch normalizeTailPoolMode(mode) {
	case "zfs-pool":
		return "OpenZFS Pool 'tank' (bf01, /mnt/tank)"
	case "btrfs-data":
		return "Btrfs Data Volume (/mnt/tank)"
	case "ext4-data":
		return "ext4 Data Volume (/mnt/tank)"
	case "xfs-data":
		return "XFS Data Volume (/mnt/tank)"
	case "raw-partition":
		return "Raw Unformatted Partition (OpenEBS/Ceph)"
	case "unallocated":
		return "None (Unallocated / Full Root)"
	default:
		return mode
	}
}

func cycleTailPoolMode(cur string) string {
	modes := []string{"zfs-pool", "btrfs-data", "ext4-data", "xfs-data", "raw-partition", "unallocated"}
	norm := normalizeTailPoolMode(cur)
	for i, m := range modes {
		if m == norm {
			return modes[(i+1)%len(modes)]
		}
	}
	return "zfs-pool"
}

// computeAutoSwapMB returns recommended swap in MiB for large disks (>= 128 GiB),
// respecting explicit SwapGB overrides (-1 = disabled, >0 = explicit GiB).
func computeAutoSwapMB(cfg InstallerConfig, diskMB int) int {
	if cfg.SwapGB < 0 {
		return 0
	}
	if cfg.SwapGB > 0 {
		return cfg.SwapGB * 1024
	}
	if diskMB < largeDiskThresholdMB {
		return 0
	}
	ramMB := cfg.HostRAMMB
	if ramMB <= 0 {
		ramMB = 16384
	}
	if ramMB < 4096 {
		return 4096
	}
	if ramMB > 16384 {
		return 16384
	}
	return ramMB
}

// shouldUseLargeDiskTailSplit reports whether zbm/btrfs should split into
// EFI + Swap + fixed OS root + remainder tail partition.
func shouldUseLargeDiskTailSplit(cfg InstallerConfig, diskMB int) bool {
	if cfg.InstallMode != "zbm" && cfg.InstallMode != "btrfs" {
		return false
	}
	if normalizeTailPoolMode(cfg.TailMode) == "unallocated" {
		return false
	}
	if diskMB >= largeDiskThresholdMB {
		return true
	}
	return cfg.RootGB > 0 || (cfg.TailMode != "" && normalizeTailPoolMode(cfg.TailMode) != "unallocated")
}

// BuildDefaultCustomPartitions constructs the exact default GPT partition table
// for the given disk size and installer configuration.
func BuildDefaultCustomPartitions(diskMB int, cfg InstallerConfig) []CustomPartitionEntry {
	if diskMB <= 0 {
		diskMB = 32768
	}
	layout := ComputePartitionLayout(diskMB, cfg)
	var parts []CustomPartitionEntry
	add := func(role, label, fs, mp string, sizeMB int, rem bool) {
		parts = append(parts, CustomPartitionEntry{
			Number:     len(parts) + 1,
			Role:       role,
			Label:      label,
			FSType:     fs,
			MountPoint: mp,
			SizeMB:     sizeMB,
			Remainder:  rem,
		})
	}
	switch cfg.InstallMode {
	case "zbm":
		add("esp", "ZBM-EFI", "vfat", "/boot/efi", layout.EfiMB, false)
		if layout.SwapMB > 0 {
			add("swap", "axon_swap", "swap", "", layout.SwapMB, false)
		}
		if layout.DataMB > 0 {
			add("data", "axon_data", cfg.DataFSType, "/var/lib/eluvixos", layout.DataMB, false)
		}
		if layout.TankMB > 0 {
			add("zroot", "axon_zroot_1", "zfs", "", layout.ZfsMB, false)
			addTailCustomPartition(&parts, cfg.TailMode)
		} else {
			add("zroot", "axon_zfs_1", "zfs", "", 0, true)
		}
	case "btrfs":
		add("bios", "bios_grub", "bios_grub", "", 3, false)
		add("esp", "AXON_EFI", "vfat", "/boot/efi", layout.EfiMB, false)
		if layout.SwapMB > 0 {
			add("swap", "axon_swap", "swap", "", layout.SwapMB, false)
		}
		if layout.DataMB > 0 {
			add("data", "axon_data", cfg.DataFSType, "/var/lib/eluvixos", layout.DataMB, false)
		}
		if layout.TankMB > 0 {
			add("btrfs", "axon_btrfs_1", "btrfs", "/", layout.BtrfsMB, false)
			addTailCustomPartition(&parts, cfg.TailMode)
		} else {
			add("btrfs", "axon_btrfs_1", "btrfs", "/", 0, true)
		}
	default:
		add("bios", "bios_grub", "bios_grub", "", 3, false)
		add("esp", "AXON_EFI", "vfat", "/boot/efi", layout.EfiMB, false)
		add("root_a", "axon_root_a", cfg.RootFSType, "/", layout.SlotAMB, false)
		if layout.SlotBMB > 0 {
			add("root_b", "axon_root_b", cfg.RootFSType, "", layout.SlotBMB, false)
		}
		if layout.LogsMB > 0 {
			add("logs", "axon_logs", cfg.LogsFSType, "/var/log", layout.LogsMB, false)
		}
		if layout.SwapMB > 0 {
			add("swap", "axon_swap", "swap", "", layout.SwapMB, false)
		}
		if layout.ZfsMB > 0 {
			add("data", "axon_data", cfg.DataFSType, "/var/lib/eluvixos", layout.DataMB, false)
			add("tank", "axon_zfs_1", "zfs", "", 0, true)
		} else {
			add("data", "axon_data", cfg.DataFSType, "/var/lib/eluvixos", 0, true)
		}
	}
	return renumberCustomPartitions(parts)
}

func addTailCustomPartition(parts *[]CustomPartitionEntry, tailMode string) {
	num := len(*parts) + 1
	switch normalizeTailPoolMode(tailMode) {
	case "zfs-pool":
		*parts = append(*parts, CustomPartitionEntry{Number: num, Role: "tank", Label: "axon_zfs_1", FSType: "zfs", Remainder: true})
	case "btrfs-data":
		*parts = append(*parts, CustomPartitionEntry{Number: num, Role: "tank", Label: "axon_tank_1", FSType: "btrfs", MountPoint: "/mnt/tank", Remainder: true})
	case "ext4-data":
		*parts = append(*parts, CustomPartitionEntry{Number: num, Role: "tank", Label: "axon_tank_1", FSType: "ext4", MountPoint: "/mnt/tank", Remainder: true})
	case "xfs-data":
		*parts = append(*parts, CustomPartitionEntry{Number: num, Role: "tank", Label: "axon_tank_1", FSType: "xfs", MountPoint: "/mnt/tank", Remainder: true})
	case "raw-partition":
		*parts = append(*parts, CustomPartitionEntry{Number: num, Role: "tank", Label: "axon_raw_1", FSType: "raw", Remainder: true})
	}
}

func renumberCustomPartitions(parts []CustomPartitionEntry) []CustomPartitionEntry {
	out := make([]CustomPartitionEntry, len(parts))
	copy(out, parts)
	for i := range out {
		out[i].Number = i + 1
	}
	return out
}

// ResolveCustomPartitionSizes resolves each entry's concrete MiB size plus unallocated free MiB.
func ResolveCustomPartitionSizes(diskMB int, parts []CustomPartitionEntry) ([]int, int) {
	usableMB := diskMB - 16
	if usableMB < 0 {
		usableMB = 0
	}
	sizes := make([]int, len(parts))
	fixedTotal := 0
	remIdx := -1
	for i, pt := range parts {
		if pt.Remainder {
			remIdx = i
			continue
		}
		sizes[i] = pt.SizeMB
		fixedTotal += pt.SizeMB
	}
	freeMB := usableMB - fixedTotal
	if freeMB < 0 {
		freeMB = 0
	}
	if remIdx >= 0 {
		sizes[remIdx] = freeMB
		return sizes, 0
	}
	return sizes, freeMB
}

// ValidateCustomPartitions verifies safety, capacity, labels, mount points, and mode requirements.
func ValidateCustomPartitions(diskMB int, mode string, parts []CustomPartitionEntry) error {
	if len(parts) == 0 {
		return fmt.Errorf("partition table cannot be empty")
	}
	usableMB := diskMB - 16
	fixedMB, remCount := 0, 0
	hasESP, hasZroot, hasBtrfs, hasRootA, hasRootB, hasData := false, false, false, false, false, false
	mounts := map[string]bool{}
	for i, pt := range parts {
		if !safePartLabelRe.MatchString(pt.Label) {
			return fmt.Errorf("partition p%d label %q must match [A-Za-z0-9][A-Za-z0-9_-]{0,31}", i+1, pt.Label)
		}
		if pt.MountPoint != "" {
			if !safeMountPathRe.MatchString(pt.MountPoint) || strings.Contains(pt.MountPoint, "..") {
				return fmt.Errorf("partition p%d has unsafe mount point %q", i+1, pt.MountPoint)
			}
			if mounts[pt.MountPoint] {
				return fmt.Errorf("duplicate mount point %q on partition p%d", pt.MountPoint, i+1)
			}
			mounts[pt.MountPoint] = true
		}
		if pt.Remainder {
			remCount++
			if i != len(parts)-1 {
				return fmt.Errorf("remainder partition p%d must be the last partition on disk", i+1)
			}
		} else {
			if pt.SizeMB < 1 {
				return fmt.Errorf("partition p%d size must be >= 1 MiB", i+1)
			}
			fixedMB += pt.SizeMB
		}
		switch pt.Role {
		case "esp":
			hasESP = true
		case "zroot":
			hasZroot = true
		case "btrfs":
			hasBtrfs = true
		case "root_a":
			hasRootA = true
		case "root_b":
			hasRootB = true
		case "data":
			hasData = true
		}
	}
	if remCount > 1 {
		return fmt.Errorf("at most one remainder partition is permitted (found %d)", remCount)
	}
	if fixedMB > usableMB || (remCount == 1 && fixedMB+64 > usableMB) {
		return fmt.Errorf("partitions require %d MiB, exceeding usable disk capacity (%d MiB)", fixedMB, usableMB)
	}
	sizes, _ := ResolveCustomPartitionSizes(diskMB, parts)
	for i, pt := range parts {
		if pt.Role == "esp" && sizes[i] < 256 {
			return fmt.Errorf("EFI partition p%d (%d MiB) must be >= 256 MiB", i+1, sizes[i])
		}
		if pt.Role == "zroot" && sizes[i] < 4096 {
			return fmt.Errorf("ZFS zroot partition p%d (%d MiB) must be >= 4096 MiB", i+1, sizes[i])
		}
		if pt.Role == "btrfs" && sizes[i] < 6144 {
			return fmt.Errorf("Btrfs root partition p%d (%d MiB) must be >= 6144 MiB", i+1, sizes[i])
		}
		if (pt.Role == "root_a" || pt.Role == "root_b") && sizes[i] < 2048 {
			return fmt.Errorf("OS root slot p%d (%d MiB) must be >= 2048 MiB", i+1, sizes[i])
		}
	}
	if !hasESP {
		return fmt.Errorf("an EFI System Partition (role=esp) is required")
	}
	switch mode {
	case "zbm":
		if !hasZroot {
			return fmt.Errorf("ZFS+ZBM mode requires a ZFS system partition (role=zroot)")
		}
	case "btrfs":
		if !hasBtrfs {
			return fmt.Errorf("Btrfs mode requires a Btrfs root partition (role=btrfs)")
		}
	case "ab":
		if !hasRootA || !hasRootB || !hasData {
			return fmt.Errorf("Dual-Root A/B mode requires root_a, root_b, and data partitions")
		}
	case "rolling":
		if !hasRootA {
			return fmt.Errorf("Rolling mode requires a root_a partition")
		}
	}
	return nil
}

// ParseCustomSizeMB parses user size inputs like "64G", "512M", "1.5T", or "remainder".
func ParseCustomSizeMB(raw string) (sizeMB int, isRemainder bool, err error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "remainder", "rest", "max", "all", "100%":
		return 0, true, nil
	}
	mul := 1.0
	numStr := s
	switch {
	case strings.HasSuffix(s, "tib"):
		mul, numStr = 1024*1024, strings.TrimSuffix(s, "tib")
	case strings.HasSuffix(s, "tb"):
		mul, numStr = 1024*1024, strings.TrimSuffix(s, "tb")
	case strings.HasSuffix(s, "t"):
		mul, numStr = 1024*1024, strings.TrimSuffix(s, "t")
	case strings.HasSuffix(s, "gib"):
		mul, numStr = 1024, strings.TrimSuffix(s, "gib")
	case strings.HasSuffix(s, "gb"):
		mul, numStr = 1024, strings.TrimSuffix(s, "gb")
	case strings.HasSuffix(s, "g"):
		mul, numStr = 1024, strings.TrimSuffix(s, "g")
	case strings.HasSuffix(s, "mib"):
		numStr = strings.TrimSuffix(s, "mib")
	case strings.HasSuffix(s, "mb"):
		numStr = strings.TrimSuffix(s, "mb")
	case strings.HasSuffix(s, "m"):
		numStr = strings.TrimSuffix(s, "m")
	default:
		// Bare integer defaults to GiB for operator convenience (e.g. "64" -> 64 GiB)
		mul = 1024
	}
	val, parseErr := strconv.ParseFloat(strings.TrimSpace(numStr), 64)
	if parseErr != nil || val <= 0 {
		return 0, false, fmt.Errorf("invalid size %q (use e.g. 64G, 512M, 1T, or remainder)", raw)
	}
	mb := int(val * mul)
	if mb < 1 {
		return 0, false, fmt.Errorf("size must be at least 1 MiB")
	}
	return mb, false, nil
}

// SerializeCustomPartitionSpec formats validated custom partitions into a shell-safe semicolon-separated spec:
// role:fstype:sizeMB_or_remainder:label:mountpoint;...
func SerializeCustomPartitionSpec(parts []CustomPartitionEntry) string {
	var items []string
	for _, pt := range parts {
		sz := strconv.Itoa(pt.SizeMB)
		if pt.Remainder {
			sz = "remainder"
		}
		items = append(items, fmt.Sprintf("%s:%s:%s:%s:%s", pt.Role, pt.FSType, sz, pt.Label, pt.MountPoint))
	}
	return strings.Join(items, ";")
}

// RenderCustomPartitionBar renders an ANSI proportional bar for custom partition tables.
func RenderCustomPartitionBar(diskMB int, parts []CustomPartitionEntry, width int) string {
	if width < 24 {
		width = 64
	}
	sizes, freeMB := ResolveCustomPartitionSizes(diskMB, parts)
	total := 0
	for _, s := range sizes {
		total += s
	}
	total += freeMB
	if total <= 0 {
		total = 1
	}
	type seg struct {
		label string
		mb    int
		color string
		char  string
	}
	var segments []seg
	for i, pt := range parts {
		if pt.Role == "bios" {
			continue
		}
		segments = append(segments, seg{
			label: customPartBarLabel(pt),
			mb:    sizes[i],
			color: customPartColor(pt),
			char:  "█",
		})
	}
	if freeMB >= 16 {
		segments = append(segments, seg{label: "Free", mb: freeMB, color: colorDim, char: "░"})
	}
	counts := make([]int, len(segments))
	used := 0
	for i, s := range segments {
		c := (s.mb * width) / total
		if c < 2 {
			c = 2
		}
		counts[i] = c
		used += c
	}
	diff := width - used
	for diff != 0 && len(segments) > 0 {
		idx := 0
		for i := range segments {
			if counts[i] > counts[idx] {
				idx = i
			}
		}
		if diff > 0 {
			counts[idx] += diff
			break
		}
		if counts[idx] <= 2 {
			break
		}
		counts[idx]--
		diff++
	}
	var sb strings.Builder
	sb.WriteString("  [")
	for i, s := range segments {
		sb.WriteString(s.color + strings.Repeat(s.char, counts[i]) + colorReset)
	}
	sb.WriteString("]\n  ")
	for i, s := range segments {
		if i > 0 {
			sb.WriteString("  ")
		}
		sb.WriteString(fmt.Sprintf("%s■%s %s (%s)", s.color, colorReset, s.label, formatMiBShort(s.mb)))
	}
	return sb.String()
}

func customPartBarLabel(pt CustomPartitionEntry) string {
	switch pt.Role {
	case "esp":
		return pt.Label
	case "swap":
		return "Swap"
	case "zroot":
		return "ZFS:zroot"
	case "btrfs":
		return "Btrfs:@+Snapper"
	case "tank":
		if pt.FSType == "zfs" {
			return "ZFS:tank"
		}
		return strings.ToUpper(pt.FSType) + ":tank"
	default:
		if pt.MountPoint != "" {
			return pt.MountPoint
		}
		return pt.Label
	}
}

func customPartColor(pt CustomPartitionEntry) string {
	switch pt.Role {
	case "esp":
		return colorBlue + colorBold
	case "swap":
		return colorYellow + colorBold
	case "zroot", "root_a":
		return colorEmerald + colorBold
	case "btrfs", "root_b":
		return colorCyan + colorBold
	case "tank":
		return colorGreen + colorBold
	case "data":
		return colorMagenta + colorBold
	default:
		return colorBrightCya + colorBold
	}
}

func formatMiBShort(mb int) string {
	if mb >= 1024 {
		return fmt.Sprintf("%.1fG", float64(mb)/1024.0)
	}
	return fmt.Sprintf("%dM", mb)
}

// runPartitionEditorScreen provides a full-featured interactive partition table editor inside Step 3.
func runPartitionEditorScreen(cfg *InstallerConfig, diskMB int, reader *bufio.Reader) {
	working := make([]CustomPartitionEntry, len(cfg.CustomPartitions))
	if len(cfg.CustomPartitions) > 0 {
		copy(working, cfg.CustomPartitions)
	} else {
		working = BuildDefaultCustomPartitions(diskMB, *cfg)
	}
	cursor := 0
	status := "Customize partitions below. Press [Enter] to validate & save, [Q] to cancel."

	for {
		clearScreen()
		fmt.Printf("%s%s╔══════════════════════════════════════════════════════════════════════════════╗%s\n", colorCyan, colorBold, colorReset)
		fmt.Printf("%s%s║  INTERACTIVE PARTITION TABLE EDITOR  (Mode: %-7s  Disk: %-8s)       ║%s\n",
			colorCyan, colorBold, strings.ToUpper(cfg.InstallMode), formatMiBShort(diskMB), colorReset)
		fmt.Printf("%s%s╚══════════════════════════════════════════════════════════════════════════════╝%s\n\n", colorCyan, colorBold, colorReset)

		fmt.Println(RenderCustomPartitionBar(diskMB, working, 66))
		fmt.Println()
		sizes, freeMB := ResolveCustomPartitionSizes(diskMB, working)
		fmt.Printf("   #   %-8s  %-10s  %-9s  %-16s  %s\n", "Role", "Size", "FS", "Label", "Mount / Pool")
		fmt.Println("  ──────────────────────────────────────────────────────────────────────────────")
		for i, pt := range working {
			cur := "  "
			if i == cursor {
				cur = colorEmerald + colorBold + "➜ " + colorReset
			}
			szStr := formatMiBShort(sizes[i])
			if pt.Remainder {
				szStr += " (rem)"
			}
			mp := pt.MountPoint
			if mp == "" {
				switch pt.Role {
				case "zroot":
					mp = "pool:zroot"
				case "tank":
					if pt.FSType == "zfs" {
						mp = "pool:tank (/mnt/tank)"
					} else {
						mp = "unformatted"
					}
				case "swap":
					mp = "swap"
				default:
					mp = "-"
				}
			}
			fmt.Printf("  %sp%-2d %-8s  %-10s  %-9s  %-16s  %s\n", cur, i+1, pt.Role, szStr, pt.FSType, pt.Label, mp)
		}
		if freeMB >= 16 {
			fmt.Printf("       %-8s  %-10s  %-9s  %-16s  %s\n", "free", formatMiBShort(freeMB), "-", "-", "unallocated space")
		}
		fmt.Println("\n────────────────────────────────────────────────────────────────────────────────")
		fmt.Printf(" %sStatus:%s %s\n", colorBold, colorReset, status)
		fmt.Println("────────────────────────────────────────────────────────────────────────────────")
		fmt.Printf(" %sEdit:%s [↑/↓] Select  [R] Resize  [A] Add Partition  [D] Delete  [F] Filesystem\n", colorDim, colorReset)
		fmt.Printf(" %sMore:%s [M] Mount Point  [L] Label  [U/W] Move Up/Down  [T] Cycle Tail  [X] Reset\n", colorDim, colorReset)
		fmt.Printf(" %sExit:%s [Enter] Validate & Save  [Q/Esc] Cancel\n", colorDim, colorReset)

		key := readRawKey()
		switch key {
		case "UP", "K":
			if cursor > 0 {
				cursor--
			}
		case "DOWN", "J":
			if cursor < len(working)-1 {
				cursor++
			}
		case "R":
			if cursor < len(working) {
				status = promptResizePartition(working, cursor, diskMB, reader)
			}
		case "A":
			var addedIdx int
			working, addedIdx, status = promptAddPartition(working, diskMB, reader)
			if addedIdx >= 0 && addedIdx < len(working) {
				cursor = addedIdx
			}
		case "D":
			if cursor < len(working) {
				pt := working[cursor]
				if pt.Role == "esp" || pt.Role == "bios" || pt.Role == "zroot" || pt.Role == "btrfs" || pt.Role == "root_a" {
					status = colorYellow + fmt.Sprintf("Cannot delete required %s partition p%d.", pt.Role, pt.Number) + colorReset
				} else {
					working = renumberCustomPartitions(append(working[:cursor], working[cursor+1:]...))
					if cursor >= len(working) && cursor > 0 {
						cursor--
					}
					status = fmt.Sprintf("Deleted partition (%s).", pt.Label)
				}
			}
		case "F":
			if cursor < len(working) {
				status = cycleCustomPartFS(&working[cursor])
			}
		case "M":
			if cursor < len(working) {
				fmt.Printf("\n Enter mount point for p%d (e.g. /var/log, /srv, /mnt/tank, or - for none) [%s]: ", cursor+1, working[cursor].MountPoint)
				line, _ := reader.ReadString('\n')
				mp := strings.TrimSpace(line)
				if mp == "-" || strings.EqualFold(mp, "none") {
					working[cursor].MountPoint = ""
					status = fmt.Sprintf("Cleared mount point on p%d.", cursor+1)
				} else if mp != "" && safeMountPathRe.MatchString(mp) && !strings.Contains(mp, "..") {
					working[cursor].MountPoint = mp
					status = fmt.Sprintf("Set p%d mount point -> %s.", cursor+1, mp)
				} else {
					status = colorRed + "Invalid mount point (must start with / and contain no spaces or ..)." + colorReset
				}
			}
		case "L":
			if cursor < len(working) {
				fmt.Printf("\n Enter label for p%d [%s]: ", cursor+1, working[cursor].Label)
				line, _ := reader.ReadString('\n')
				lbl := strings.TrimSpace(line)
				if safePartLabelRe.MatchString(lbl) {
					working[cursor].Label = lbl
					status = fmt.Sprintf("Renamed p%d label -> %s.", cursor+1, lbl)
				} else {
					status = colorRed + "Invalid label (use letters, digits, _, -)." + colorReset
				}
			}
		case "U":
			if cursor > 0 && !working[cursor].Remainder {
				working[cursor], working[cursor-1] = working[cursor-1], working[cursor]
				working = renumberCustomPartitions(working)
				cursor--
				status = fmt.Sprintf("Moved partition up to p%d.", cursor+1)
			}
		case "W":
			if cursor < len(working)-1 && !working[cursor+1].Remainder {
				working[cursor], working[cursor+1] = working[cursor+1], working[cursor]
				working = renumberCustomPartitions(working)
				cursor++
				status = fmt.Sprintf("Moved partition down to p%d.", cursor+1)
			}
		case "T":
			cfg.TailMode = cycleTailPoolMode(cfg.TailMode)
			working = BuildDefaultCustomPartitions(diskMB, *cfg)
			cursor = len(working) - 1
			status = "Switched tail remainder -> " + tailPoolModeDisplay(cfg.TailMode)
		case "X":
			cfg.CustomPartitions = nil
			working = BuildDefaultCustomPartitions(diskMB, *cfg)
			cursor = 0
			status = "Reset partition table to guided defaults."
		case "ENTER":
			if err := ValidateCustomPartitions(diskMB, cfg.InstallMode, working); err != nil {
				status = colorRed + "Validation failed: " + err.Error() + colorReset
				continue
			}
			cfg.CustomPartitions = renumberCustomPartitions(working)
			return
		case "Q", "ESC", "EOF":
			return
		}
	}
}

func promptResizePartition(working []CustomPartitionEntry, idx, diskMB int, reader *bufio.Reader) string {
	pt := &working[idx]
	if pt.Role == "bios" {
		return colorYellow + "BIOS boot partition is fixed at 3 MiB." + colorReset
	}
	sizes, _ := ResolveCustomPartitionSizes(diskMB, working)
	fmt.Printf("\n Resize p%d (%s, current %s). Enter size (e.g. 64G, 512M, 16G, or remainder): ", idx+1, pt.Label, formatMiBShort(sizes[idx]))
	line, _ := reader.ReadString('\n')
	mb, isRem, err := ParseCustomSizeMB(line)
	if err != nil {
		return colorRed + err.Error() + colorReset
	}
	if isRem {
		if idx != len(working)-1 {
			return colorRed + "Only the last partition on disk can be set to remainder (move it down first)." + colorReset
		}
		for i := range working {
			if i != idx && working[i].Remainder {
				working[i].Remainder = false
				working[i].SizeMB = sizes[i]
			}
		}
		pt.Remainder = true
		pt.SizeMB = 0
		return fmt.Sprintf("Set p%d (%s) -> remainder.", idx+1, pt.Label)
	}
	pt.Remainder = false
	pt.SizeMB = mb
	return fmt.Sprintf("Resized p%d (%s) -> %s.", idx+1, pt.Label, formatMiBShort(mb))
}

func promptAddPartition(working []CustomPartitionEntry, diskMB int, reader *bufio.Reader) ([]CustomPartitionEntry, int, string) {
	fmt.Print("\n New partition size (e.g. 16G, 32G, 512M, or remainder) [16G]: ")
	szRaw, _ := reader.ReadString('\n')
	if strings.TrimSpace(szRaw) == "" {
		szRaw = "16G"
	}
	mb, isRem, err := ParseCustomSizeMB(szRaw)
	if err != nil {
		return working, -1, colorRed + err.Error() + colorReset
	}
	fmt.Print(" Filesystem (ext4|xfs|btrfs|zfs|swap|raw) [ext4]: ")
	fsRaw, _ := reader.ReadString('\n')
	fs := strings.ToLower(strings.TrimSpace(fsRaw))
	if fs == "" {
		fs = "ext4"
	}
	role := "extra"
	defaultMP := ""
	switch fs {
	case "ext4", "xfs", "btrfs":
		defaultMP = fmt.Sprintf("/mnt/part%d", len(working)+1)
	case "zfs":
		role = "tank"
	case "swap":
		role = "swap"
	case "raw":
		role = "extra"
	default:
		return working, -1, colorRed + "Unsupported filesystem (use ext4, xfs, btrfs, zfs, swap, or raw)." + colorReset
	}
	mp := ""
	if defaultMP != "" {
		fmt.Printf(" Mount point (or - for none) [%s]: ", defaultMP)
		mpRaw, _ := reader.ReadString('\n')
		mpTrim := strings.TrimSpace(mpRaw)
		if mpTrim == "" {
			mp = defaultMP
		} else if mpTrim != "-" && !strings.EqualFold(mpTrim, "none") {
			mp = mpTrim
		}
	}
	defaultLbl := fmt.Sprintf("axon_part_%d", len(working)+1)
	if fs == "swap" {
		defaultLbl = "axon_swap"
	} else if fs == "zfs" {
		defaultLbl = "axon_zfs_1"
	}
	fmt.Printf(" Partition label [%s]: ", defaultLbl)
	lblRaw, _ := reader.ReadString('\n')
	lbl := strings.TrimSpace(lblRaw)
	if lbl == "" {
		lbl = defaultLbl
	}
	entry := CustomPartitionEntry{
		Role:       role,
		Label:      lbl,
		FSType:     fs,
		MountPoint: mp,
		SizeMB:     mb,
		Remainder:  isRem,
	}
	insertIdx := len(working)
	if !isRem && len(working) > 0 && working[len(working)-1].Remainder {
		insertIdx = len(working) - 1
	}
	updated := make([]CustomPartitionEntry, 0, len(working)+1)
	updated = append(updated, working[:insertIdx]...)
	updated = append(updated, entry)
	updated = append(updated, working[insertIdx:]...)
	updated = renumberCustomPartitions(updated)
	if err := ValidateCustomPartitions(diskMB, "", updated); err != nil && strings.Contains(err.Error(), "exceeding") {
		return working, -1, colorRed + err.Error() + colorReset
	}
	return updated, insertIdx, fmt.Sprintf("Added p%d (%s %s).", insertIdx+1, fs, lbl)
}

func cycleCustomPartFS(pt *CustomPartitionEntry) string {
	if pt.Role == "esp" || pt.Role == "bios" || pt.Role == "zroot" || pt.Role == "btrfs" {
		return colorYellow + fmt.Sprintf("Core %s partition filesystem cannot be changed here.", pt.Role) + colorReset
	}
	order := []string{"ext4", "xfs", "btrfs", "zfs", "swap", "raw"}
	next := "ext4"
	for i, f := range order {
		if f == pt.FSType {
			next = order[(i+1)%len(order)]
			break
		}
	}
	pt.FSType = next
	switch next {
	case "zfs":
		pt.Role, pt.MountPoint = "tank", ""
	case "swap":
		pt.Role, pt.MountPoint = "swap", ""
	case "raw":
		pt.MountPoint = ""
	default:
		if pt.Role == "swap" {
			pt.Role = "extra"
		}
		if pt.Role == "tank" && pt.MountPoint == "" {
			pt.MountPoint = "/mnt/tank"
		}
	}
	return fmt.Sprintf("Changed p%d (%s) filesystem -> %s.", pt.Number, pt.Label, pt.FSType)
}
