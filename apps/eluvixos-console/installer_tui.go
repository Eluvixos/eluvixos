package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

// Additional ANSI styling constants for the Next-Gen TUI Installer
const (
	colorEmerald   = "\033[38;5;48m"
	colorBrightCya = "\033[38;5;51m"
	colorMagenta   = "\033[35m"
	colorBgEmerald = "\033[48;5;23m"
	colorBgDark    = "\033[48;5;235m"
)

// DiskContentKind classifies the detected contents of a candidate storage disk.
type DiskContentKind string

const (
	DiskContentEmpty    DiskContentKind = "empty"
	DiskContentAxonwall DiskContentKind = "axonwall"
	DiskContentOtherOS  DiskContentKind = "other_os"
	DiskContentData     DiskContentKind = "data"
)

// DiskDevice represents a candidate block storage device discovered on the host.
type DiskDevice struct {
	Name           string // e.g. "nvme0n1", "vda", "sda"
	Path           string // e.g. "/dev/nvme0n1"
	Model          string
	Transport      string // "NVMe", "VirtIO", "SATA/SAS"
	SizeBytes      uint64
	SizeMB         int
	SizeGB         float64
	Removable      bool
	Mounted        bool
	Role           string // "system", "zfs-data", "zfs-slog", "zfs-l2arc", "zfs-spare", "none"
	SystemDisk     bool
	ZfsExtra       bool
	ContentKind    DiskContentKind // "empty", "axonwall", "other_os", "data"
	ContentSummary string          // Human-readable summary of detected OS / EluvixOS / data / empty
	ContentDetails []string        // Per-partition / signature diagnostic lines
}

// PartitionProbe captures filesystem and partition table metadata for one partition or signature.
type PartitionProbe struct {
	Name      string
	Path      string
	FSType    string
	Label     string
	PartLabel string
	PartType  string // lowercase GPT Partition Type GUID or MBR hex type (e.g. "0x83")
}

// DiskProbeInput holds all raw and OS-reported metadata collected from a block device.
type DiskProbeInput struct {
	DiskPath      string
	PTType        string // "gpt", "dos", or ""
	HasBootSector bool
	WholeFSType   string
	WholeLabel    string
	Partitions    []PartitionProbe
}

// InstallerConfig holds all user choices for the Next-Gen Appliance Installer.
type InstallerConfig struct {
	Edition        string   // "axonwall", "minimal", "vault", "k3s-storage", or "beaver"
	OSFamily       string   // "debian" or "alpine"
	InstallMode    string   // "ab", "zbm", "btrfs", "rolling"
	SlotMB         int      // 2048, 4096, 8192, 16384
	RootFSType     string   // "ext4" or "xfs"
	DataFSType     string   // "ext4" or "xfs"
	SystemDisks    []string // e.g. ["/dev/nvme0n1", "/dev/nvme1n1"]
	ZfsAllocMode   string   // "remainder", "split", "custom", "none"
	CustomZfsGB    int      // custom GB when ZfsAllocMode == "custom"
	ZfsExtraDisks  []string // dedicated whole disks for ZFS Data VDEVs
	ZfsSlogDisks   []string // dedicated whole disks for ZFS Separate Intent Log (ZIL / SLOG)
	ZfsL2arcDisks  []string // dedicated whole disks for ZFS Level 2 ARC (L2ARC read cache)
	ZfsSpareDisks  []string // dedicated whole disks for ZFS Hot Spares
	ZfsTopology    string   // "auto", "stripe", "mirror", "raidz1", "raidz2", "raidz3"
	LogsEnabled    bool     // dedicated /var/log partition (axon_logs)
	LogsGB         int      // size of /var/log in GB (default 8)
	LogsFSType     string   // "xfs" or "ext4"
	LuksEnabled    bool     // LUKS2 AES-XTS-512 encryption on /var/lib/eluvixos
	LuksTPM2       bool     // hardware TPM 2.0 PCR 0+2+7 auto-unlock
	LuksPassphrase string   // passphrase for LUKS2 volume
	Hostname         string   // appliance hostname
	AdminUser        string   // default "admin"
	AdminPassword    string   // plaintext or scrypt hash for installed appliance
	AdminGitHubUser  string   // optional GitHub username for https://github.com/<user>.keys
	AdminSSHKeys     []string // validated OpenSSH public keys for first admin
	LDAPEnabled      bool     // provision first admin + SSH keys straight into LDAP
	LDAPMode         string   // "embedded" (OpenLDAP+SSSD) or "external" (OpenLDAP/FreeIPA)
	LDAPDomain       string   // DNS domain for embedded OpenLDAP Base DN (default axonwall.local)
	LDAPURI          string   // external LDAP URI (ldaps://... or ldap://...)
	LDAPBaseDN       string   // external LDAP Base DN (e.g. dc=corp,dc=example)
	LDAPSchema       string   // "rfc2307" (sshPublicKey) or "freeipa" (ipaSshPubKey)
	LDAPBindDN       string   // optional external LDAP bind DN for user/key provisioning
	LDAPBindPassword string   // optional external LDAP bind password (never logged)
	LDAPCACertPath   string   // optional CA cert file path for external LDAP TLS
	KeepPartitions   bool     // preserve pre-partitioned disk layout created in root shell
	// Selective-partition (dual-boot) install: erase only SelectiveTargets,
	// preserve the partition table and every other partition (see
	// selective_partition.go). Implies KeepPartitions in the emitted config.
	SelectivePartitions     bool
	SelectiveESPMode        string // "reuse" (default) or "create"
	SelectiveESPPartition   string // existing ESP to reuse, or AXON_EFI partition to format
	SelectiveTargets        []SelectiveTarget
	SelectiveConfirm        string // exact "ERASE <paths...>" phrase typed by operator
	SelectiveAllowUnlabeled bool
	K3sRole                 string   // "server" (default) or "agent"
	K3sServerURL            string   // control plane URL (e.g. https://10.0.0.1:6443) when K3sRole == "agent" or HA join
	K3sJoinToken            string   // cluster join token
	K3sPairServer           string   // EluvixOS control-plane host:port used for LAN pairing
	K3sPairBundlePath       string   // path to mode-0600 /run/eluvixos/k3s-pair-*.json bundle
	K3sPairSummary          string   // human-readable pairing summary for TUI display
	ZfsArcMaxMB             int      // 0 = auto-tuned from host RAM
	StarterPacks            []string // optional starter pack IDs seeded on first boot (axonwall + beaver editions)
	UkiSku                  string   // hardware UKI SKU: sku-vm-virtio, sku-x86-intel-n100-i226, etc.
	UkiSourceMode           string   // "network" or "local" (attached USB/block device or filesystem path)
	UkiSourcePath           string   // local path or /dev/part:/rel/path.efi
	UkiDownloadURL          string   // optional explicit https:// URL for network download
	UkiExpectedSHA256       string   // optional/paired 64-char hex digest for .efi verification
	UkiPairServer           string   // EluvixOS Hub host:port used for Edge UKI pairing
	UkiPairBundlePath       string   // path to mode-0600 /run/eluvixos/uki-pair-*.json
	UkiPairSummary          string   // human-readable pairing summary
	RootGB                  int                    // fixed system root GB in zbm/btrfs large-disk mode (0 = auto 64G)
	SwapGB                  int                    // swap partition GB (0 = auto on >=128G disks, -1 = disabled)
	TailMode                string                 // remainder partition mode: "zfs-pool" (default), "btrfs-data", "ext4-data", "xfs-data", "raw-partition", "unallocated"
	HostRAMMB               int                    // detected host RAM in MiB for swap auto-sizing
	CustomPartitions        []CustomPartitionEntry // operator-edited partition table from Interactive Partition Editor
	customDiskRoles         bool                   // true once operator manually changes disk roles in Step 2
}

type installerStarterPack struct {
	ID          string
	Name        string
	Description string
}

var canonicalInstallerStarterPacks = []installerStarterPack{
	{ID: "enterprise-ngfw", Name: "Enterprise NGFW Pack", Description: "Suricata IDS/IPS + CrowdSec Bouncer + FRRouting + High Availability + OpenLDAP/SSSD + Etckeeper"},
	{ID: "remote-access-vpn", Name: "Remote Access & PQ VPN Pack", Description: "OpenVPN 2.6 DCO + strongSwan IKEv2 IPsec + Headscale Mesh + Rosenpass Post-Quantum"},
	{ID: "operator-diagnostics", Name: "Operator Workstation & Diagnostics Pack", Description: "ZSH/Neovim Workstation + Packet Capture/Tracer + Web Terminal + Etckeeper GitOps"},
	{ID: "ai-observability", Name: "Sovereign AI & Observability Pack", Description: "AI Copilot + MCP Control + Coroot eBPF APM + NetFlow Collector + Topology Studio"},
	{ID: "beaver-log-server", Name: "Beaver Log Server Pack", Description: "TLS Syslog Ingest (rsyslog/syslog-ng) + Grafana Loki + Immutable S3 Archive"},
}

func normalizeStarterPacks(packs []string) []string {
	if len(packs) == 0 {
		return nil
	}
	want := make(map[string]bool, len(packs))
	for _, p := range packs {
		clean := strings.TrimSpace(p)
		if clean != "" {
			want[clean] = true
		}
	}
	var out []string
	for _, def := range canonicalInstallerStarterPacks {
		if want[def.ID] {
			out = append(out, def.ID)
		}
	}
	return out
}

func toggleStarterPack(packs []string, id string) []string {
	current := normalizeStarterPacks(packs)
	var next []string
	removed := false
	for _, p := range current {
		if p == id {
			removed = true
			continue
		}
		next = append(next, p)
	}
	if !removed {
		next = append(next, id)
	}
	return normalizeStarterPacks(next)
}

// ComputeDefaultZfsArcMaxMB returns the recommended OpenZFS ARC memory cap in MiB for the given total host RAM.
func ComputeDefaultZfsArcMaxMB(ramMB int) int {
	switch {
	case ramMB <= 2048:
		return 384
	case ramMB <= 4096:
		return 512
	case ramMB <= 8192:
		return 1024
	default:
		return ramMB / 4
	}
}

// PartitionLayout represents the computed MiB sizes for visual preview and execution.
type PartitionLayout struct {
	TotalMB int
	EfiMB   int
	SlotAMB int
	SlotBMB int
	LogsMB  int
	SwapMB  int
	DataMB  int
	ZfsMB   int
	BtrfsMB int
	TankMB  int
}

// readEditionFile returns the canonical edition from /etc/eluvixos/edition,
// or "" when the file is absent, empty, or does not name a known edition.
// The updater trusts this file first (D-M9 marker); the installer reads it
// the same way. Enforcement (failing closed on a garbage value) lives in
// the shell installer, the updater, and postinst — this reader only
// agrees with the file when it is valid, and otherwise falls through to
// the legacy signals.
func readEditionFile() string {
	data, err := os.ReadFile("/etc/eluvixos/edition")
	if err != nil {
		return ""
	}
	switch strings.TrimSpace(string(data)) {
	case "axonwall", "minimal", "vault", "k3s-storage", "beaver":
		return strings.TrimSpace(string(data))
	default:
		return ""
	}
}

// DefaultInstallerConfig returns the recommended factory defaults for the current runtime.
func DefaultInstallerConfig() InstallerConfig {
	return defaultInstallerConfigFrom("/etc/eluvixos/edition", "/etc/eluvixos", "/proc/cmdline")
}

func defaultInstallerConfigFrom(editionPath, markerDir, cmdlinePath string) InstallerConfig {
	edition := "axonwall"
	hostname := "axonwall"
	k3sRole := "server"
	// D-M9 / C-M12: the canonical edition file first — when it names a known
	// edition (including "axonwall"), that explicit file wins and legacy
	// markers or /proc/cmdline must NOT override it.
	editionFromFile := false
	markerFound := false
	if data, err := os.ReadFile(editionPath); err == nil {
		switch strings.TrimSpace(string(data)) {
		case "axonwall", "minimal", "vault", "k3s-storage", "beaver", "edge-uki":
			edition = strings.TrimSpace(string(data))
			editionFromFile = true
		}
	}
	if !editionFromFile {
		if _, err := os.Stat(filepath.Join(markerDir, ".k3s-edition")); err == nil {
			edition = "k3s-storage"
			markerFound = true
		} else if _, err := os.Stat(filepath.Join(markerDir, ".vault-edition")); err == nil {
			edition = "vault"
			markerFound = true
		} else if _, err := os.Stat(filepath.Join(markerDir, ".minimal-edition")); err == nil {
			edition = "minimal"
			markerFound = true
		} else if _, err := os.Stat(filepath.Join(markerDir, ".beaver-edition")); err == nil {
			edition = "beaver"
			markerFound = true
		}
	}
	if data, err := os.ReadFile(cmdlinePath); err == nil {
		tokens := strings.Fields(string(data))
		if !editionFromFile && !markerFound && edition == "axonwall" {
			for _, tok := range tokens {
				switch tok {
				case "axonwall_edition=k3s-storage", "axonwall.edition=k3s-storage":
					edition = "k3s-storage"
				case "axonwall_edition=vault", "axonwall.edition=vault":
					edition = "vault"
				case "axonwall_edition=minimal", "axonwall.edition=minimal":
					edition = "minimal"
				case "axonwall_edition=beaver", "axonwall.edition=beaver":
					edition = "beaver"
				case "axonwall_edition=edge-uki", "axonwall.edition=edge-uki":
					edition = "edge-uki"
				case "axonwall_edition=axonwall", "axonwall.edition=axonwall":
					edition = "axonwall"
				}
			}
		}
		for _, tok := range tokens {
			if tok == "axonwall.k3s_role=agent" || tok == "axonwall_k3s_role=agent" {
				k3sRole = "agent"
			}
		}
	}
	switch edition {
	case "minimal":
		hostname = "axonwall-minimal"
	case "k3s-storage":
		hostname = "axonwall-storage"
	case "vault":
		hostname = "axonwall-vault"
	case "beaver":
		hostname = "axonwall-beaver"
	case "edge-uki":
		hostname = "axonwall-edge"
	}
	installMode := "ab"
	if edition == "edge-uki" {
		installMode = "uki-compact"
	}
	osFamily := "debian"
	if _, err := os.Stat("/etc/alpine-release"); err == nil {
		osFamily = "alpine"
	} else if data, err := os.ReadFile("/etc/os-release"); err == nil {
		osFamily = DetectInstallerOSFamily(string(data))
	}
	tpmPresent := hasTPM2Device()
	adminPass := ""
	if _, err := os.Stat("/etc/eluvixos/.password_changed"); err == nil {
		if u, p := getAdminCredentials(); strings.HasPrefix(p, "scrypt$") {
			_ = u
			adminPass = p
		}
	}
	return InstallerConfig{
		Edition:       edition,
		OSFamily:      osFamily,
		InstallMode:   installMode,
		SlotMB:        4096,
		RootFSType:    "ext4",
		DataFSType:    "ext4",
		ZfsAllocMode:  "remainder",
		CustomZfsGB:   16,
		ZfsTopology:   "auto",
		LogsEnabled:   false,
		LogsGB:        8,
		LogsFSType:    "xfs",
		LuksEnabled:   false,
		LuksTPM2:      tpmPresent,
		Hostname:      hostname,
		AdminUser:     "admin",
		AdminPassword: adminPass,
		LDAPMode:      "embedded",
		LDAPSchema:    "rfc2307",
		K3sRole:       k3sRole,
		ZfsArcMaxMB:   0,
		UkiSku:        "sku-vm-virtio",
		UkiSourceMode: "network",
	}
}

// cycleEdition cycles cfg.Edition through "axonwall" -> "minimal" -> "vault" -> "beaver" -> "k3s-storage" -> "edge-uki" -> "axonwall",
// updating cfg.Hostname when empty or matching one of the factory default hostnames.
func cycleEdition(cfg *InstallerConfig) {
	if cfg == nil {
		return
	}
	isDefaultHostname := cfg.Hostname == "" ||
		cfg.Hostname == "axonwall" ||
		cfg.Hostname == "axonwall-minimal" ||
		cfg.Hostname == "axonwall-vault" ||
		cfg.Hostname == "axonwall-beaver" ||
		cfg.Hostname == "axonwall-storage" ||
		cfg.Hostname == "axonwall-edge"
	switch cfg.Edition {
	case "minimal":
		cfg.Edition = "vault"
		if isDefaultHostname {
			cfg.Hostname = "axonwall-vault"
		}
	case "vault":
		cfg.Edition = "beaver"
		if isDefaultHostname {
			cfg.Hostname = "axonwall-beaver"
		}
		// Beaver variant preset: seed its pack (mix-and-match stays
		// available after install; this is a default, not a lock-in).
		cfg.StarterPacks = []string{"beaver-log-server"}
	case "beaver":
		cfg.Edition = "k3s-storage"
		if isDefaultHostname {
			cfg.Hostname = "axonwall-storage"
		}
		if cfg.K3sRole == "" {
			cfg.K3sRole = "server"
		}
	case "k3s-storage":
		cfg.Edition = "edge-uki"
		if isDefaultHostname {
			cfg.Hostname = "axonwall-edge"
		}
		if cfg.InstallMode != "uki-compact" && cfg.InstallMode != "uki-dual-esp" {
			cfg.InstallMode = "uki-compact"
		}
		if cfg.UkiSku == "" {
			cfg.UkiSku = "sku-vm-virtio"
		}
		if cfg.UkiSourceMode == "" {
			cfg.UkiSourceMode = "network"
		}
	case "edge-uki":
		cfg.Edition = "axonwall"
		if isDefaultHostname {
			cfg.Hostname = "axonwall"
		}
		if cfg.InstallMode == "uki-compact" || cfg.InstallMode == "uki-dual-esp" {
			cfg.InstallMode = "ab"
		}
	default:
		cfg.Edition = "minimal"
		if isDefaultHostname {
			cfg.Hostname = "axonwall-minimal"
		}
	}
	if cfg.Edition != "axonwall" && cfg.Edition != "beaver" {
		cfg.StarterPacks = nil
	}
	if cfg.Edition != "edge-uki" && (cfg.InstallMode == "uki-compact" || cfg.InstallMode == "uki-dual-esp") {
		cfg.InstallMode = "ab"
	}
	if cfg.Edition == "edge-uki" {
		cfg.LDAPEnabled = false
	} else if (cfg.Edition == "vault" || cfg.Edition == "k3s-storage") && cfg.LDAPEnabled && cfg.LDAPMode == "embedded" {
		cfg.LDAPMode = "external"
	}
}

func isPartitionOfDisk(partPath, diskPath string) bool {
	if diskPath == "" || !strings.HasPrefix(partPath, diskPath) {
		return false
	}
	rem := partPath[len(diskPath):]
	if rem == "" {
		return false
	}
	lastChar := diskPath[len(diskPath)-1]
	if lastChar >= '0' && lastChar <= '9' {
		if rem[0] != 'p' || len(rem) < 2 {
			return false
		}
		rem = rem[1:]
	}
	for i := 0; i < len(rem); i++ {
		if rem[i] < '0' || rem[i] > '9' {
			return false
		}
	}
	return true
}

func diskHasPrecreatedAxonwallPartitions(diskPath string) bool {
	if diskPath == "" {
		return false
	}
	for _, dir := range []string{"/dev/disk/by-label", "/dev/disk/by-partlabel"} {
		for _, lbl := range []string{"axon_root_a", "axon_root", "AXON_EFI", "AXONWALL_ESP", "AXON_ESP_A", "AXON_ESP_B", "axon_data", "axon_zfs_1", "axon_zfs", "axon_btrfs_1", "axon_btrfs"} {
			if target, err := filepath.EvalSymlinks(filepath.Join(dir, lbl)); err == nil {
				if target == diskPath || isPartitionOfDisk(target, diskPath) {
					return true
				}
			}
		}
	}
	return false
}

func isNetworkExplicitlyConfigured() bool {
	if _, err := os.Stat("/etc/eluvixos/.interfaces_configured"); err == nil {
		return true
	}
	if _, err := os.Stat("/var/lib/eluvixos/etc-axonwall/.interfaces_configured"); err == nil {
		return true
	}
	return false
}

func formatPreInstallNetworkSummary() string {
	if !isNetworkExplicitlyConfigured() {
		return "Auto-Detect on Firstboot (Use CLI [2]/[3] to customize)"
	}
	cfg := readCurrentNetworkConfig()
	var parts []string
	if cfg.WanDevice != "" {
		wanDesc := cfg.WanMode
		if cfg.WanMode == "static" && cfg.WanIP != "" {
			wanDesc = cfg.WanIP
		}
		parts = append(parts, fmt.Sprintf("WAN=%s (%s)", cfg.WanDevice, wanDesc))
	}
	if cfg.LanDevice != "" {
		lanDesc := cfg.LanMode
		if cfg.LanMode == "static" && cfg.LanIP != "" {
			lanDesc = cfg.LanIP
		}
		parts = append(parts, fmt.Sprintf("LAN=%s (%s)", cfg.LanDevice, lanDesc))
	}
	if cfg.Opt1Device != "" {
		opt1Desc := cfg.Opt1Mode
		if cfg.Opt1Mode == "static" && cfg.Opt1IP != "" {
			opt1Desc = cfg.Opt1IP
		}
		parts = append(parts, fmt.Sprintf("OPT1=%s (%s)", cfg.Opt1Device, opt1Desc))
	}
	if cfg.Opt2Device != "" {
		opt2Desc := cfg.Opt2Mode
		if cfg.Opt2Mode == "static" && cfg.Opt2IP != "" {
			opt2Desc = cfg.Opt2IP
		}
		parts = append(parts, fmt.Sprintf("OPT2=%s (%s)", cfg.Opt2Device, opt2Desc))
	}
	if len(parts) == 0 {
		return "Auto-Detect on Firstboot (Use CLI [2]/[3] to customize)"
	}
	return strings.Join(parts, ", ")
}

func hasTPM2Device() bool {
	if _, err := os.Stat("/dev/tpmrm0"); err == nil {
		return true
	}
	if _, err := os.Stat("/dev/tpm0"); err == nil {
		return true
	}
	return false
}

func hasUEFIFirmware() bool {
	_, err := os.Stat("/sys/firmware/efi")
	return err == nil
}

func detectCloudInitSeed() string {
	candidates := []string{
		"/var/lib/partman/cloud-config.yaml",
		"/var/lib/cloud/seed/nocloud-net/user-data",
		"/etc/eluvixos/cloud-config.yaml",
	}
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && info.Size() > 0 {
			return c
		}
	}
	return ""
}

// DiscoverDisks scans /sys/block and returns candidate block storage devices with content metadata.
func DiscoverDisks() []DiskDevice {
	return DiscoverDisksForEdition("axonwall")
}

// DiscoverDisksForEdition scans /sys/block using edition-aware minimum disk sizes (>= 512 MiB for edge-uki).
func DiscoverDisksForEdition(edition string) []DiskDevice {
	entries, err := os.ReadDir("/sys/block")
	if err != nil {
		return nil
	}
	mountsBytes, _ := os.ReadFile("/proc/mounts")
	mountsStr := string(mountsBytes)
	swapsBytes, _ := os.ReadFile("/proc/swaps")
	swapsStr := string(swapsBytes)
	var zpoolStatusStr string
	if zOut, zErr := exec.Command("zpool", "status", "-P").Output(); zErr == nil {
		zpoolStatusStr = string(zOut)
	}

	var raw []DiskDevice
	for _, entry := range entries {
		name := entry.Name()
		devPath := "/dev/" + name
		sysPath := filepath.Join("/sys/block", name)

		sizeStr, err := os.ReadFile(filepath.Join(sysPath, "size"))
		if err != nil {
			continue
		}
		sectors, err := strconv.ParseUint(strings.TrimSpace(string(sizeStr)), 10, 64)
		if err != nil {
			continue
		}
		sizeBytes := sectors * 512
		sizeMB := int(sizeBytes / (1024 * 1024))
		sizeGB := float64(sizeBytes) / (1024.0 * 1024.0 * 1024.0)

		remStr, _ := os.ReadFile(filepath.Join(sysPath, "removable"))
		removable := strings.TrimSpace(string(remStr)) == "1"

		modelBytes, _ := os.ReadFile(filepath.Join(sysPath, "device/model"))
		model := strings.TrimSpace(string(modelBytes))
		if model == "" {
			if strings.HasPrefix(name, "vd") {
				model = "VirtIO Block Disk"
			} else if strings.HasPrefix(name, "nvme") {
				model = "NVMe Solid State Drive"
			} else {
				model = "Block Storage Device"
			}
		}

		transport := "SATA/SAS"
		if strings.HasPrefix(name, "nvme") {
			transport = "NVMe"
		} else if strings.HasPrefix(name, "vd") {
			transport = "VirtIO"
		} else if strings.HasPrefix(name, "mmcblk") {
			transport = "eMMC"
		}

		mounted := isDiskBusyOrHeld(devPath, name, mountsStr, swapsStr, zpoolStatusStr, "/sys/block")

		raw = append(raw, DiskDevice{
			Name:      name,
			Path:      devPath,
			Model:     model,
			Transport: transport,
			SizeBytes: sizeBytes,
			SizeMB:    sizeMB,
			SizeGB:    sizeGB,
			Removable: removable,
			Mounted:   mounted,
		})
	}

	candidates := FilterCandidateDisksForEdition(raw, edition)
	if len(candidates) > 0 {
		blkidMap := collectBlkidMap()
		byLabelMap := collectSymlinkLabelMap("/dev/disk/by-label")
		byPartLabelMap := collectSymlinkLabelMap("/dev/disk/by-partlabel")
		for i := range candidates {
			kind, summary, details := probeDiskContentWithMaps(candidates[i].Path, blkidMap, byLabelMap, byPartLabelMap)
			candidates[i].ContentKind = kind
			candidates[i].ContentSummary = summary
			candidates[i].ContentDetails = details
		}
	}
	return candidates
}

// ProbeDiskContent inspects a block device and classifies its existing OS, EluvixOS, data, or empty status.
func ProbeDiskContent(devPath string) (DiskContentKind, string, []string) {
	return probeDiskContentWithMaps(devPath, collectBlkidMap(), collectSymlinkLabelMap("/dev/disk/by-label"), collectSymlinkLabelMap("/dev/disk/by-partlabel"))
}

func probeDiskContentWithMaps(devPath string, blkidMap map[string]map[string]string, byLabelMap, byPartLabelMap map[string]string) (DiskContentKind, string, []string) {
	in := DiskProbeInput{
		DiskPath: devPath,
	}

	rawHeader := readRawDiskHeader(devPath)
	rawProbe := inspectRawDiskHeader(devPath, rawHeader)
	in.PTType = rawProbe.PTType
	in.HasBootSector = rawProbe.HasBootSector
	in.WholeFSType = rawProbe.WholeFSType
	in.WholeLabel = rawProbe.WholeLabel

	partMap := make(map[string]PartitionProbe)
	var partOrder []string
	addOrMergePart := func(p PartitionProbe) {
		if p.Path == "" {
			return
		}
		if p.Name == "" {
			p.Name = filepath.Base(p.Path)
		}
		existing, exists := partMap[p.Path]
		if !exists {
			partOrder = append(partOrder, p.Path)
			partMap[p.Path] = p
			return
		}
		if existing.FSType == "" {
			existing.FSType = p.FSType
		}
		if existing.Label == "" {
			existing.Label = p.Label
		}
		if existing.PartLabel == "" {
			existing.PartLabel = p.PartLabel
		}
		if existing.PartType == "" {
			existing.PartType = p.PartType
		}
		partMap[p.Path] = existing
	}

	for _, rp := range rawProbe.Partitions {
		addOrMergePart(rp)
	}

	// Enumerate kernel-recognized child partitions from /sys/block/<base>/
	base := filepath.Base(devPath)
	if sysEntries, err := os.ReadDir(filepath.Join("/sys/block", base)); err == nil {
		for _, se := range sysEntries {
			pName := se.Name()
			if !strings.HasPrefix(pName, base) {
				continue
			}
			pPath := "/dev/" + pName
			if isPartitionOfDisk(pPath, devPath) {
				addOrMergePart(PartitionProbe{Name: pName, Path: pPath})
			}
		}
	}

	// Merge whole-disk and partition metadata from blkid output
	if wholeMeta, ok := blkidMap[devPath]; ok {
		if in.WholeFSType == "" {
			in.WholeFSType = wholeMeta["TYPE"]
		}
		if in.WholeLabel == "" {
			in.WholeLabel = wholeMeta["LABEL"]
		}
		if in.PTType == "" {
			in.PTType = strings.ToLower(wholeMeta["PTTYPE"])
		}
	}
	if in.WholeLabel == "" {
		if lbl, ok := byLabelMap[devPath]; ok {
			in.WholeLabel = lbl
		}
	}

	for bDev, meta := range blkidMap {
		if !isPartitionOfDisk(bDev, devPath) {
			continue
		}
		addOrMergePart(PartitionProbe{
			Name:      filepath.Base(bDev),
			Path:      bDev,
			FSType:    meta["TYPE"],
			Label:     meta["LABEL"],
			PartLabel: meta["PARTLABEL"],
			PartType:  strings.ToLower(meta["PARTTYPE"]),
		})
	}

	for devNode, lbl := range byLabelMap {
		if isPartitionOfDisk(devNode, devPath) {
			addOrMergePart(PartitionProbe{Name: filepath.Base(devNode), Path: devNode, Label: lbl})
		}
	}
	for devNode, plbl := range byPartLabelMap {
		if isPartitionOfDisk(devNode, devPath) {
			addOrMergePart(PartitionProbe{Name: filepath.Base(devNode), Path: devNode, PartLabel: plbl})
		}
	}

	sort.Strings(partOrder)
	for _, pPath := range partOrder {
		in.Partitions = append(in.Partitions, partMap[pPath])
	}

	return ClassifyDiskContent(in)
}

func readRawDiskHeader(devPath string) []byte {
	f, err := os.Open(devPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	// Read 256 KiB to cover GPT/MBR/filesystem signatures plus ZFS vdev L0 uberblocks (128..256 KiB).
	buf := make([]byte, 262144)
	n, _ := io.ReadFull(f, buf)
	if n <= 0 {
		return nil
	}
	return buf[:n]
}

func partPathForIndex(diskPath string, idx int) string {
	if diskPath == "" {
		return fmt.Sprintf("p%d", idx)
	}
	last := diskPath[len(diskPath)-1]
	if last >= '0' && last <= '9' {
		return fmt.Sprintf("%sp%d", diskPath, idx)
	}
	return fmt.Sprintf("%s%d", diskPath, idx)
}

func formatGPTGUID(b []byte) string {
	if len(b) < 16 {
		return ""
	}
	d1 := binary.LittleEndian.Uint32(b[0:4])
	d2 := binary.LittleEndian.Uint16(b[4:6])
	d3 := binary.LittleEndian.Uint16(b[6:8])
	return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		d1, d2, d3, b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
}

func decodeUTF16LELabel(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	var units []uint16
	for i := 0; i+1 < len(b); i += 2 {
		u := binary.LittleEndian.Uint16(b[i : i+2])
		if u == 0 {
			break
		}
		units = append(units, u)
	}
	return strings.TrimSpace(string(utf16.Decode(units)))
}

// inspectRawDiskHeader extracts partition tables, GPT type GUIDs/labels, MBR entries, and raw whole-disk signatures from up to 256 KiB.
func inspectRawDiskHeader(diskPath string, buf []byte) DiskProbeInput {
	res := DiskProbeInput{DiskPath: diskPath}
	if len(buf) == 0 {
		return res
	}

	if len(buf) >= 6 && string(buf[0:6]) == "LUKS\xba\xbe" {
		res.WholeFSType = "crypto_luks"
	} else if len(buf) >= 4 && string(buf[0:4]) == "XFSB" {
		res.WholeFSType = "xfs"
	} else if len(buf) >= 1082 && binary.LittleEndian.Uint16(buf[1080:1082]) == 0xEF53 {
		res.WholeFSType = "ext4"
	} else if len(buf) >= 520 && string(buf[512:520]) == "LABELONE" {
		res.WholeFSType = "LVM2_member"
	} else if hasZfsUberblock(buf) {
		res.WholeFSType = "zfs_member"
	}

	// Check GPT header at LBA 1 (byte offset 512)
	if len(buf) >= 512+92 && string(buf[512:520]) == "EFI PART" {
		res.PTType = "gpt"
		partEntryLBA := binary.LittleEndian.Uint64(buf[512+72 : 512+80])
		numEntries := binary.LittleEndian.Uint32(buf[512+80 : 512+84])
		entrySize := binary.LittleEndian.Uint32(buf[512+84 : 512+88])
		if partEntryLBA >= 2 && partEntryLBA < 64 && entrySize >= 128 && entrySize <= 512 {
			tableStart := int(partEntryLBA) * 512
			for idx := uint32(0); idx < numEntries; idx++ {
				off := tableStart + int(idx)*int(entrySize)
				if off+int(entrySize) > len(buf) {
					break
				}
				entry := buf[off : off+int(entrySize)]
				allZero := true
				for j := 0; j < 16; j++ {
					if entry[j] != 0 {
						allZero = false
						break
					}
				}
				if allZero {
					continue
				}
				pPath := partPathForIndex(diskPath, int(idx)+1)
				res.Partitions = append(res.Partitions, PartitionProbe{
					Name:      filepath.Base(pPath),
					Path:      pPath,
					PartType:  formatGPTGUID(entry[0:16]),
					PartLabel: decodeUTF16LELabel(entry[56:128]),
				})
			}
		}
		return res
	}

	// Check MBR signature at bytes 510..511
	if len(buf) >= 512 && buf[510] == 0x55 && buf[511] == 0xAA {
		hasMBRParts := false
		for i := 0; i < 4; i++ {
			off := 446 + i*16
			partType := buf[off+4]
			if partType != 0 && partType != 0xEE {
				hasMBRParts = true
				pPath := partPathForIndex(diskPath, i+1)
				res.Partitions = append(res.Partitions, PartitionProbe{
					Name:     filepath.Base(pPath),
					Path:     pPath,
					PartType: fmt.Sprintf("0x%02x", partType),
				})
			}
		}
		if hasMBRParts {
			res.PTType = "dos"
		} else {
			res.HasBootSector = true
		}
		return res
	}

	limit := len(buf)
	if limit > 4096 {
		limit = 4096
	}
	for i := 0; i < limit; i++ {
		if buf[i] != 0 {
			res.HasBootSector = true
			break
		}
	}
	return res
}

func collectBlkidMap() map[string]map[string]string {
	out, err := exec.Command("blkid").Output()
	if err != nil {
		return nil
	}
	return parseBlkidOutput(string(out))
}

// parseBlkidOutput parses plain BusyBox or util-linux blkid output lines into a device -> key/value map.
func parseBlkidOutput(out string) map[string]map[string]string {
	result := make(map[string]map[string]string)
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		colonIdx := strings.IndexByte(line, ':')
		if colonIdx <= 0 {
			continue
		}
		dev := strings.TrimSpace(line[:colonIdx])
		rest := strings.TrimSpace(line[colonIdx+1:])
		if dev == "" || rest == "" {
			continue
		}
		kv := make(map[string]string)
		i := 0
		for i < len(rest) {
			for i < len(rest) && (rest[i] == ' ' || rest[i] == '\t') {
				i++
			}
			if i >= len(rest) {
				break
			}
			eqIdx := strings.IndexByte(rest[i:], '=')
			if eqIdx < 0 {
				break
			}
			key := strings.ToUpper(strings.TrimSpace(rest[i : i+eqIdx]))
			i += eqIdx + 1
			if i >= len(rest) {
				break
			}
			var val string
			if rest[i] == '"' {
				i++
				start := i
				for i < len(rest) {
					if rest[i] == '\\' && i+1 < len(rest) {
						i += 2
						continue
					}
					if rest[i] == '"' {
						break
					}
					i++
				}
				val = strings.ReplaceAll(rest[start:i], `\"`, `"`)
				if i < len(rest) && rest[i] == '"' {
					i++
				}
			} else {
				start := i
				for i < len(rest) && rest[i] != ' ' && rest[i] != '\t' {
					i++
				}
				val = rest[start:i]
			}
			if key != "" && val != "" {
				kv[key] = val
			}
		}
		if len(kv) > 0 {
			result[dev] = kv
		}
	}
	return result
}

func hasZfsUberblock(buf []byte) bool {
	const zfsUberblockMagic = 0x00bab10c
	const start = 0x20000 // 128 KiB: ZFS vdev label L0 uberblock array start
	const end = 0x40000   // 256 KiB: ZFS vdev label L0 uberblock array end
	for off := start; off+8 <= len(buf) && off < end; off += 1024 {
		if binary.LittleEndian.Uint64(buf[off:off+8]) == zfsUberblockMagic ||
			binary.BigEndian.Uint64(buf[off:off+8]) == zfsUberblockMagic {
			return true
		}
	}
	return false
}

func isDiskBusyOrHeld(devPath, base, mountsStr, swapsStr, zpoolStatusStr, sysBlockRoot string) bool {
	for _, line := range strings.Split(mountsStr, "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && (fields[0] == devPath || isPartitionOfDisk(fields[0], devPath)) {
			return true
		}
	}
	for _, line := range strings.Split(swapsStr, "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && strings.HasPrefix(fields[0], "/dev/") && (fields[0] == devPath || isPartitionOfDisk(fields[0], devPath)) {
			return true
		}
	}
	for _, tok := range strings.Fields(zpoolStatusStr) {
		if !strings.HasPrefix(tok, "/dev/") {
			continue
		}
		if tok == devPath || isPartitionOfDisk(tok, devPath) {
			return true
		}
		if resolved, err := filepath.EvalSymlinks(tok); err == nil {
			if resolved == devPath || isPartitionOfDisk(resolved, devPath) {
				return true
			}
		}
	}
	if sysBlockRoot == "" {
		sysBlockRoot = "/sys/block"
	}
	if base != "" {
		if holders, err := os.ReadDir(filepath.Join(sysBlockRoot, base, "holders")); err == nil && len(holders) > 0 {
			return true
		}
		if entries, err := os.ReadDir(filepath.Join(sysBlockRoot, base)); err == nil {
			for _, se := range entries {
				pName := se.Name()
				if !strings.HasPrefix(pName, base) {
					continue
				}
				if holders, err := os.ReadDir(filepath.Join(sysBlockRoot, base, pName, "holders")); err == nil && len(holders) > 0 {
					return true
				}
			}
		}
	}
	return false
}

func decodeUdevEscapedLabel(s string) string {
	if !strings.Contains(s, `\x`) {
		return s
	}
	var out bytes.Buffer
	out.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if i+3 < len(s) && s[i] == '\\' && s[i+1] == 'x' {
			if b, err := strconv.ParseUint(s[i+2:i+4], 16, 8); err == nil {
				out.WriteByte(byte(b))
				i += 3
				continue
			}
		}
		out.WriteByte(s[i])
	}
	return out.String()
}

func collectSymlinkLabelMap(dir string) map[string]string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	res := make(map[string]string)
	for _, e := range entries {
		full := filepath.Join(dir, e.Name())
		target, err := filepath.EvalSymlinks(full)
		if err != nil || target == "" {
			continue
		}
		if _, exists := res[target]; !exists {
			res[target] = decodeUdevEscapedLabel(e.Name())
		}
	}
	return res
}

func isAxonwallDiskLabel(lbl string) bool {
	low := strings.ToLower(strings.TrimSpace(lbl))
	return strings.HasPrefix(low, "axon_") || low == "zbm_esp" || low == "axon_efi" || low == "axonwall_esp"
}

func hasAxonwallRaidMemberLabel(lbl string) bool {
	low := strings.ToLower(strings.TrimSpace(lbl))
	for _, prefix := range []string{"axon_root_a_", "axon_root_b_", "axon_root_", "axon_btrfs_", "axon_data_", "axon_logs_"} {
		if strings.HasPrefix(low, prefix) {
			suffix := low[len(prefix):]
			if _, err := strconv.Atoi(suffix); err == nil {
				return true
			}
		}
	}
	return false
}

// ClassifyDiskContent classifies probed block device metadata into Empty, Existing EluvixOS, Other OS, or Non-Empty Data.
func ClassifyDiskContent(in DiskProbeInput) (DiskContentKind, string, []string) {
	var details []string
	var allLabels []string
	fsSet := make(map[string]bool)
	partTypeSet := make(map[string]bool)
	zfsPools := make(map[string]bool)

	addFS := func(fs string) {
		low := strings.ToLower(strings.TrimSpace(fs))
		if low != "" {
			fsSet[low] = true
		}
	}

	if in.WholeFSType != "" || in.WholeLabel != "" {
		addFS(in.WholeFSType)
		if in.WholeLabel != "" {
			allLabels = append(allLabels, in.WholeLabel)
			if strings.EqualFold(in.WholeFSType, "zfs_member") {
				zfsPools[strings.ToLower(strings.TrimSpace(in.WholeLabel))] = true
			}
		}
		var sigParts []string
		if in.WholeFSType != "" {
			sigParts = append(sigParts, in.WholeFSType)
		}
		if in.WholeLabel != "" {
			sigParts = append(sigParts, fmt.Sprintf("label=%q", in.WholeLabel))
		}
		details = append(details, fmt.Sprintf("%s (whole disk): %s", filepath.Base(in.DiskPath), strings.Join(sigParts, " ")))
	}

	for _, p := range in.Partitions {
		addFS(p.FSType)
		if p.PartType != "" {
			partTypeSet[strings.ToLower(strings.TrimSpace(p.PartType))] = true
		}
		if p.Label != "" {
			allLabels = append(allLabels, p.Label)
			if strings.EqualFold(p.FSType, "zfs_member") {
				zfsPools[strings.ToLower(strings.TrimSpace(p.Label))] = true
			}
		}
		if p.PartLabel != "" {
			allLabels = append(allLabels, p.PartLabel)
		}
		pName := p.Name
		if pName == "" {
			pName = filepath.Base(p.Path)
		}
		if pName == "" {
			pName = "part"
		}
		var desc []string
		if p.FSType != "" {
			desc = append(desc, p.FSType)
		}
		if p.Label != "" {
			desc = append(desc, fmt.Sprintf("label=%q", p.Label))
		}
		if p.PartLabel != "" && !strings.EqualFold(p.PartLabel, p.Label) {
			desc = append(desc, fmt.Sprintf("part=%q", p.PartLabel))
		}
		if p.PartType != "" && len(desc) == 0 {
			desc = append(desc, "type="+p.PartType)
		}
		if len(desc) > 0 {
			details = append(details, fmt.Sprintf("%s: %s", pName, strings.Join(desc, " ")))
		} else {
			details = append(details, fmt.Sprintf("%s: unformatted partition", pName))
		}
	}

	if in.PTType != "" {
		details = append([]string{fmt.Sprintf("partition table: %s (%d partition(s))", strings.ToUpper(in.PTType), len(in.Partitions))}, details...)
	} else if in.HasBootSector {
		details = append(details, "raw boot sector or non-zero header data present")
	}

	// Priority 1: Existing EluvixOS Installation
	axonMatch := false
	hasRootAB := false
	hasUkiDual := false
	hasUkiCompact := false
	hasZbmEsp := false
	hasRollingRoot := false
	hasBtrfsRoot := false
	hasRaidLabel := false
	hasAxonCrypt := false
	hasAxonZfs := false
	for _, lbl := range allLabels {
		low := strings.ToLower(strings.TrimSpace(lbl))
		if isAxonwallDiskLabel(low) {
			axonMatch = true
		}
		switch {
		case strings.HasPrefix(low, "axon_esp_a") || strings.HasPrefix(low, "axon_esp_b"):
			hasUkiDual = true
		case low == "axonwall_esp":
			hasUkiCompact = true
		case strings.HasPrefix(low, "axon_root_a") || strings.HasPrefix(low, "axon_root_b"):
			hasRootAB = true
		case low == "zbm_esp":
			hasZbmEsp = true
		case low == "axon_btrfs" || hasAxonwallRaidMemberLabel(low) && strings.HasPrefix(low, "axon_btrfs_"):
			hasBtrfsRoot = true
		case low == "axon_root" || hasAxonwallRaidMemberLabel(low) && strings.HasPrefix(low, "axon_root_"):
			hasRollingRoot = true
		case strings.HasPrefix(low, "axon_crypt"):
			hasAxonCrypt = true
		case strings.HasPrefix(low, "axon_zfs"):
			hasAxonZfs = true
		}
		if hasAxonwallRaidMemberLabel(low) {
			hasRaidLabel = true
		}
	}
	if zfsPools["zroot"] && (hasAxonZfs || hasZbmEsp || axonMatch) {
		axonMatch = true
	}

	if axonMatch {
		arch := "EluvixOS Storage/Data Layout"
		switch {
		case hasUkiDual:
			arch = "Edge UKI Dual-ESP A/B"
		case hasUkiCompact:
			arch = "Edge UKI Compact A/B"
		case hasRootAB:
			arch = "Dual-Root A/B"
		case hasZbmEsp || zfsPools["zroot"]:
			arch = "ZFSBootMenu Root-on-ZFS"
		case hasBtrfsRoot:
			arch = "Btrfs + Snapper Root"
		case hasRollingRoot:
			arch = "Rolling Single-Root"
		}
		var mods []string
		if fsSet["linux_raid_member"] || partTypeSet["a19d880f-05fc-4d3b-a006-743f0f84911e"] || partTypeSet["0xfd"] || hasRaidLabel {
			mods = append(mods, "RAID-1")
		}
		if fsSet["crypto_luks"] || hasAxonCrypt || partTypeSet["ca7d7ccb-63ed-4c53-861c-1742536059cc"] {
			mods = append(mods, "LUKS2")
		}
		if len(mods) > 0 {
			arch += " + " + strings.Join(mods, " + ")
		}
		return DiskContentAxonwall, fmt.Sprintf("EluvixOS Installation (%s)", arch), details
	}

	// Priority 2: Other Operating Systems (Windows, macOS, BSD/TrueNAS, ESXi, ZFS Root, Linux)
	hasLabelSubstr := func(subs ...string) bool {
		for _, lbl := range allLabels {
			low := strings.ToLower(lbl)
			for _, sub := range subs {
				if strings.Contains(low, sub) {
					return true
				}
			}
		}
		return false
	}

	hasESP := partTypeSet["c12a7328-f81f-11d2-ba4b-00a0c93ec93b"] || partTypeSet["0xef"] || fsSet["vfat"]
	hasMSR := partTypeSet["e3c9e316-0b5c-4db8-817d-f92df00215ae"]
	hasWinRE := partTypeSet["de94bba4-06d1-4d40-a16a-bfd50179d6ac"]

	if fsSet["bitlocker"] {
		return DiskContentOtherOS, "Windows OS (BitLocker)", details
	}
	if hasMSR || hasWinRE || (fsSet["ntfs"] && (hasESP || strings.EqualFold(in.PTType, "dos") || partTypeSet["0x07"] || hasLabelSubstr("windows", "microsoft", "winre", "system reserved", "recovery"))) {
		return DiskContentOtherOS, "Windows OS (NTFS/Boot)", details
	}

	if fsSet["apfs"] || fsSet["hfsplus"] || fsSet["hfs+"] || partTypeSet["7c3457ef-0000-11aa-aa11-00306543ecac"] || partTypeSet["48465300-0000-11aa-aa11-00306543ecac"] {
		return DiskContentOtherOS, "macOS Installation (APFS/HFS+)", details
	}

	if fsSet["ufs"] || partTypeSet["516e7cb4-6ecf-11d6-8ff8-00022d09712b"] || partTypeSet["516e7cb6-6ecf-11d6-8ff8-00022d09712b"] || partTypeSet["516e7cba-6ecf-11d6-8ff8-00022d09712b"] || zfsPools["boot-pool"] || hasLabelSubstr("freebsd", "pfsense", "opnsense", "truenas") {
		return DiskContentOtherOS, "BSD / TrueNAS OS", details
	}

	if fsSet["vmfs_volume_member"] || partTypeSet["aa31e02a-400f-11db-9590-000c2911d1b8"] {
		return DiskContentOtherOS, "VMware ESXi (VMFS)", details
	}

	for _, rootPool := range []string{"rpool", "bpool", "zroot"} {
		if zfsPools[rootPool] {
			return DiskContentOtherOS, fmt.Sprintf("ZFS Root OS (%s)", rootPool), details
		}
	}

	hasLinuxBoot := hasESP ||
		partTypeSet["21686148-6449-6e6f-744e-656564454649"] || // BIOS boot
		partTypeSet["bc13c2ff-59e6-4262-a352-b275fd6f7172"] || // Linux extended boot /boot
		partTypeSet["4f68bce3-e8cd-4db1-96e7-fbcaf984b709"] || // Linux root x86_64
		partTypeSet["b921b045-1df0-41c3-af44-4c6f280d3fae"] || // Linux root arm64
		partTypeSet["0x83"] ||
		fsSet["swap"] ||
		hasLabelSubstr("boot", "ubuntu", "debian", "fedora", "proxmox", "alpine", "rocky", "alma")

	var linuxRootFS []string
	for _, cand := range []string{"ext4", "ext3", "ext2", "xfs", "btrfs", "f2fs", "lvm2_member", "crypto_luks", "linux_raid_member", "squashfs"} {
		if fsSet[cand] {
			linuxRootFS = append(linuxRootFS, cand)
		}
	}
	if hasLinuxBoot && (len(linuxRootFS) > 0 || partTypeSet["4f68bce3-e8cd-4db1-96e7-fbcaf984b709"] || partTypeSet["b921b045-1df0-41c3-af44-4c6f280d3fae"]) {
		fsDesc := strings.Join(linuxRootFS, "/")
		if fsDesc == "" {
			fsDesc = "GPT Linux Root"
		}
		return DiskContentOtherOS, fmt.Sprintf("Linux OS Installation (%s)", fsDesc), details
	}

	// Priority 3: Any other non-empty disk (existing ZFS data pool, RAID, LVM, LUKS, filesystems, or partition table)
	if len(in.Partitions) > 0 || in.WholeFSType != "" || in.WholeLabel != "" || in.PTType != "" || in.HasBootSector {
		if fsSet["zfs_member"] && len(zfsPools) > 0 {
			var poolNames []string
			for k := range zfsPools {
				poolNames = append(poolNames, k)
			}
			sort.Strings(poolNames)
			return DiskContentData, fmt.Sprintf("Existing ZFS Pool (%s)", strings.Join(poolNames, ", ")), details
		}
		if len(fsSet) == 1 && fsSet["crypto_luks"] {
			return DiskContentData, "Existing LUKS2 Encrypted Volume", details
		}
		var fsNames []string
		for k := range fsSet {
			fsNames = append(fsNames, k)
		}
		sort.Strings(fsNames)
		if len(in.Partitions) > 0 {
			if len(fsNames) > 0 {
				return DiskContentData, fmt.Sprintf("Existing Partitions / Data (%d partition(s), %s)", len(in.Partitions), strings.Join(fsNames, "/")), details
			}
			return DiskContentData, fmt.Sprintf("Existing Partitions (%d partition(s))", len(in.Partitions)), details
		}
		if in.WholeFSType != "" {
			return DiskContentData, fmt.Sprintf("Existing Filesystem (%s)", in.WholeFSType), details
		}
		if in.PTType != "" {
			return DiskContentData, fmt.Sprintf("Existing Partition Table (%s)", strings.ToUpper(in.PTType)), details
		}
		return DiskContentData, "Non-Empty Disk (Raw Data / Boot Sector)", details
	}

	return DiskContentEmpty, "Empty Disk", nil
}

// DetectInstallerOSFamily maps /etc/os-release content to "arch", "alpine", or "debian".
func DetectInstallerOSFamily(osReleaseContent string) string {
	var idVal, idLikeVal string
	for _, rawLine := range strings.Split(osReleaseContent, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "ID=") {
			idVal = strings.ToLower(strings.Trim(strings.TrimPrefix(line, "ID="), "\"'"))
		} else if strings.HasPrefix(line, "ID_LIKE=") {
			idLikeVal = strings.ToLower(strings.Trim(strings.TrimPrefix(line, "ID_LIKE="), "\"'"))
		}
	}
	tokens := append([]string{idVal}, strings.Fields(idLikeVal)...)
	for _, tok := range tokens {
		switch tok {
		case "arch", "omarchy", "manjaro", "endeavouros", "cachyos":
			return "arch"
		case "alpine":
			return "alpine"
		case "debian", "ubuntu":
			return "debian"
		}
	}
	return "debian"
}

func isDiskNonEmpty(d DiskDevice) bool {
	if d.ContentKind == DiskContentEmpty {
		return false
	}
	return d.ContentKind != "" ||
		strings.TrimSpace(d.ContentSummary) != "" ||
		len(d.ContentDetails) > 0
}

func collectTargetDiskPaths(disks []DiskDevice, cfg InstallerConfig) []string {
	seen := make(map[string]bool)
	var ordered []string
	addPath := func(p string) {
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		ordered = append(ordered, p)
	}
	for _, group := range [][]string{cfg.SystemDisks, cfg.ZfsExtraDisks, cfg.ZfsSlogDisks, cfg.ZfsL2arcDisks, cfg.ZfsSpareDisks} {
		for _, p := range group {
			addPath(p)
		}
	}
	if len(cfg.SystemDisks) == 0 {
		for _, d := range disks {
			if d.SystemDisk || d.Role == "system" || d.ZfsExtra || strings.HasPrefix(d.Role, "zfs-") {
				addPath(d.Path)
			}
		}
		if len(ordered) == 0 && len(disks) == 1 && (disks[0].Role == "" || disks[0].Role == "none") {
			addPath(disks[0].Path)
		}
	}
	return ordered
}

// SummarizeTargetDiskWarnings inspects all assigned target disks in cfg and reports any non-empty disks.
func SummarizeTargetDiskWarnings(disks []DiskDevice, cfg InstallerConfig) (hasNonEmpty, hasAxonwall, hasOtherOS bool, warnings []string) {
	byPath := make(map[string]DiskDevice, len(disks))
	for _, d := range disks {
		byPath[d.Path] = d
	}
	orderedTargets := collectTargetDiskPaths(disks, cfg)
	for _, p := range orderedTargets {
		d, ok := byPath[p]
		if !ok || !isDiskNonEmpty(d) {
			continue
		}
		hasNonEmpty = true
		switch d.ContentKind {
		case DiskContentAxonwall:
			hasAxonwall = true
		case DiskContentOtherOS:
			hasOtherOS = true
		}
		summary := d.ContentSummary
		if summary == "" {
			summary = "Existing Data"
		}
		warnings = append(warnings, fmt.Sprintf("%s: %s", d.Path, summary))
	}
	return hasNonEmpty, hasAxonwall, hasOtherOS, warnings
}

func formatDiskContentBadge(d DiskDevice) string {
	switch d.ContentKind {
	case DiskContentAxonwall:
		summary := d.ContentSummary
		if summary == "" {
			summary = "EluvixOS Installation"
		}
		return colorYellow + colorBold + "[" + summary + "]" + colorReset
	case DiskContentOtherOS:
		summary := d.ContentSummary
		if summary == "" {
			summary = "Other OS"
		}
		return colorRed + colorBold + "[" + summary + "]" + colorReset
	case DiskContentData:
		summary := d.ContentSummary
		if summary == "" {
			summary = "Existing Data"
		}
		return colorYellow + "[" + summary + "]" + colorReset
	default:
		return colorDim + "[Empty]" + colorReset
	}
}

// FilterCandidateDisks filters out pseudo-devices, optical drives, tiny disks (<2 GiB), and mounted live media.
func FilterCandidateDisks(devices []DiskDevice) []DiskDevice {
	return FilterCandidateDisksForEdition(devices, "axonwall")
}

// FilterCandidateDisksForEdition filters candidate disks using >= 512 MiB for "edge-uki" and >= 2048 MiB for full OS editions.
func FilterCandidateDisksForEdition(devices []DiskDevice, edition string) []DiskDevice {
	minSizeMB := 2048
	if edition == "edge-uki" {
		minSizeMB = 512
	}
	var filtered []DiskDevice
	for _, d := range devices {
		if strings.HasPrefix(d.Name, "loop") ||
			strings.HasPrefix(d.Name, "ram") ||
			strings.HasPrefix(d.Name, "sr") ||
			strings.HasPrefix(d.Name, "fd") ||
			strings.HasPrefix(d.Name, "dm-") ||
			strings.HasPrefix(d.Name, "md") ||
			strings.HasPrefix(d.Name, "zd") ||
			strings.HasPrefix(d.Name, "zram") {
			continue
		}
		if d.SizeMB < minSizeMB {
			continue
		}
		if d.Mounted {
			continue
		}
		if d.Role == "" {
			if d.SystemDisk {
				d.Role = "system"
			} else if d.ZfsExtra {
				d.Role = "zfs-data"
			} else {
				d.Role = "none"
			}
		}
		filtered = append(filtered, d)
	}
	sort.Slice(filtered, func(i, j int) bool {
		return filtered[i].Path < filtered[j].Path
	})
	return filtered
}

// setDiskRole sets a DiskDevice's Role and keeps legacy boolean flags in sync.
func setDiskRole(d *DiskDevice, role string) {
	switch role {
	case "system", "zfs-data", "zfs-slog", "zfs-l2arc", "zfs-spare", "none":
		d.Role = role
	default:
		d.Role = "none"
	}
	d.SystemDisk = d.Role == "system"
	d.ZfsExtra = d.Role == "zfs-data"
}

// cycleDiskRole cycles a disk through all supported appliance storage roles.
func cycleDiskRole(d *DiskDevice) {
	order := []string{"system", "zfs-data", "zfs-slog", "zfs-l2arc", "zfs-spare", "none"}
	cur := d.Role
	if cur == "" {
		if d.SystemDisk {
			cur = "system"
		} else if d.ZfsExtra {
			cur = "zfs-data"
		} else {
			cur = "none"
		}
	}
	for i, r := range order {
		if r == cur {
			setDiskRole(d, order[(i+1)%len(order)])
			return
		}
	}
	setDiskRole(d, "system")
}

// formatDiskRoleBadge returns an ANSI-colored fixed-width badge for a disk's assigned role.
func formatDiskRoleBadge(d DiskDevice) string {
	role := d.Role
	if role == "" {
		if d.SystemDisk {
			role = "system"
		} else if d.ZfsExtra {
			role = "zfs-data"
		} else {
			role = "none"
		}
	}
	switch role {
	case "system":
		return colorEmerald + colorBold + "[OS SYSTEM]" + colorReset
	case "zfs-data":
		return colorGreen + colorBold + "[ZFS DATA ]" + colorReset
	case "zfs-slog":
		return colorYellow + colorBold + "[ZFS SLOG ]" + colorReset
	case "zfs-l2arc":
		return colorBrightCya + colorBold + "[ZFS L2ARC]" + colorReset
	case "zfs-spare":
		return colorMagenta + colorBold + "[ZFS SPARE]" + colorReset
	default:
		return colorDim + "[ UNUSED  ]" + colorReset
	}
}

// HardwareEvaluation encapsulates the self-evaluated hardware profile and recommended storage/boot decisions.
type HardwareEvaluation struct {
	TotalRAMMB        int
	FirmwareMode      string
	HasTPM2           bool
	DiskCount         int
	SystemDiskSummary string
	ZfsPoolSummary    string
	SlotSizingNote    string
	EvaluationNotes   []string
}

func detectTotalRAMMB() int {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 4096
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if kb, err := strconv.Atoi(fields[1]); err == nil && kb > 0 {
					return kb / 1024
				}
			}
		}
	}
	return 4096
}

// AutoAssignDiskRoles automatically assigns roles based on disk capacity tiers.
// For heterogeneous servers (e.g. 2x 32 GB boot disks + 2x 1 TB data disks), the smallest
// tier (1-2 disks) is assigned as "system" (OS RAID-1 Mirror) and the larger capacity tier
// is assigned as "zfs-data" (Dedicated OpenZFS storage pool).
// For homogeneous 2-disk systems, both disks are mirrored as "system".
// For homogeneous 3+ disk systems, the first 2 disks are mirrored as "system" and remaining disks become "zfs-data".
func AutoAssignDiskRoles(disks []DiskDevice) []DiskDevice {
	if len(disks) == 0 {
		return disks
	}
	out := make([]DiskDevice, len(disks))
	copy(out, disks)
	for i := range out {
		setDiskRole(&out[i], "none")
	}

	minMB := out[0].SizeMB
	for _, d := range out {
		if d.SizeMB > 0 && d.SizeMB < minMB {
			minMB = d.SizeMB
		}
	}
	if minMB <= 0 {
		setDiskRole(&out[0], "system")
		return out
	}

	var smallIdxs []int
	var largeIdxs []int
	for i, d := range out {
		if d.SizeMB <= (minMB*125)/100 {
			smallIdxs = append(smallIdxs, i)
		} else if d.SizeMB >= (minMB*150)/100 {
			largeIdxs = append(largeIdxs, i)
		}
	}

	// Heterogeneous storage layout (e.g. 2x 32GB OS + 2x 1TB Data)
	if len(smallIdxs) >= 1 && len(smallIdxs) <= 2 && len(largeIdxs) >= 1 {
		for _, idx := range smallIdxs {
			setDiskRole(&out[idx], "system")
		}
		// Find largest capacity tier among largeIdxs for primary ZFS Data pool
		maxMB := 0
		for _, idx := range largeIdxs {
			if out[idx].SizeMB > maxMB {
				maxMB = out[idx].SizeMB
			}
		}
		for _, idx := range largeIdxs {
			if out[idx].SizeMB >= (maxMB*80)/100 {
				setDiskRole(&out[idx], "zfs-data")
			}
		}
		return out
	}

	// Homogeneous disks: evaluate optimal redundancy automatically
	if len(out) == 1 {
		setDiskRole(&out[0], "system")
	} else if len(out) == 2 && len(smallIdxs) == 2 {
		// 2 identical disks -> automatic RAID-1 system mirror
		setDiskRole(&out[0], "system")
		setDiskRole(&out[1], "system")
	} else if len(out) >= 3 && len(smallIdxs) >= 3 {
		// 3+ identical disks -> mirror first 2 for OS, assign remaining to ZFS Data pool
		setDiskRole(&out[0], "system")
		setDiskRole(&out[1], "system")
		for i := 2; i < len(out); i++ {
			setDiskRole(&out[i], "zfs-data")
		}
	} else {
		setDiskRole(&out[0], "system")
	}
	return out
}

type HardwareEvalResult = HardwareEvaluation

func recommendedSlotGBForDiskMB(primaryMB int) int {
	switch {
	case primaryMB < 24576: // < 24 GB
		return 2
	case primaryMB < 65536: // 24 - 64 GB
		return 4
	case primaryMB < 204800: // 64 - 200 GB
		return 8
	default: // >= 200 GB
		return 16
	}
}

func normalizeSlotMBForMode(cfg *InstallerConfig, recommendedSlotGB int, primaryMB ...int) {
	if cfg == nil {
		return
	}
	diskMB := 65536
	if len(primaryMB) > 0 && primaryMB[0] > 0 {
		diskMB = primaryMB[0]
	}
	switch cfg.InstallMode {
	case "zbm", "btrfs":
		cfg.SlotMB = 0
	case "rolling":
		minRollingMB := 8192
		if cfg.Edition == "k3s-storage" && diskMB < 32768 {
			minRollingMB = 4096
		}
		if cfg.SlotMB < minRollingMB {
			cfg.SlotMB = minRollingMB
		}
	default: // "ab"
		if cfg.SlotMB < 2048 {
			slotMB := recommendedSlotGB * 1024
			if slotMB < 2048 {
				slotMB = 4096
			}
			cfg.SlotMB = slotMB
		}
	}
}

// RefreshHardwareEval updates the HardwareEvaluation summary from the current disks and cfg
// without overwriting user-configured disk roles, SlotMB, LuksTPM2, or ZfsAllocMode.
func RefreshHardwareEval(disks []DiskDevice, cfg *InstallerConfig) HardwareEvaluation {
	primaryMB := syncDiskRolesAndConfig(disks, cfg)

	if cfg.Edition == "k3s-storage" && !cfg.customDiskRoles && !cfg.KeepPartitions &&
		len(disks) > 1 && len(cfg.ZfsExtraDisks) == 0 &&
		len(cfg.ZfsSlogDisks) == 0 && len(cfg.ZfsL2arcDisks) == 0 && len(cfg.ZfsSpareDisks) == 0 {
		firstSys := -1
		for i, d := range disks {
			if d.Role == "system" {
				firstSys = i
				break
			}
		}
		if firstSys < 0 {
			setDiskRole(&disks[0], "system")
			firstSys = 0
		}
		assignedExtra := false
		for i := range disks {
			if i == firstSys {
				continue
			}
			if disks[i].Role == "system" || disks[i].Role == "none" || disks[i].Role == "" {
				setDiskRole(&disks[i], "zfs-data")
				assignedExtra = true
			}
		}
		if assignedExtra {
			primaryMB = syncDiskRolesAndConfig(disks, cfg)
			if cfg.InstallMode != "zbm" && cfg.InstallMode != "btrfs" {
				cfg.ZfsAllocMode = "none"
			}
		}
	}

	ramMB := detectTotalRAMMB()
	if cfg.HostRAMMB == 0 && ramMB > 0 {
		cfg.HostRAMMB = ramMB
	}
	fwMode := "Legacy BIOS"
	if hasUEFIFirmware() {
		fwMode = "UEFI"
	}
	tpm := hasTPM2Device()

	if cfg.ZfsAllocMode == "" {
		if len(cfg.ZfsExtraDisks) > 0 && cfg.InstallMode != "zbm" && cfg.InstallMode != "btrfs" {
			cfg.ZfsAllocMode = "none"
		} else {
			cfg.ZfsAllocMode = "remainder"
		}
	}
	if cfg.ZfsTopology == "" {
		cfg.ZfsTopology = "auto"
	}

	resolvedTopo := cfg.ZfsTopology
	if resolvedTopo == "" || resolvedTopo == "auto" {
		vdevCount := len(cfg.ZfsExtraDisks)
		if vdevCount == 0 {
			vdevCount = len(cfg.SystemDisks)
		}
		resolvedTopo = "stripe"
		switch {
		case vdevCount == 2:
			resolvedTopo = "mirror"
		case vdevCount >= 3 && vdevCount <= 4:
			resolvedTopo = "raidz1"
		case vdevCount >= 5:
			resolvedTopo = "raidz2"
		}
	}

	sysSummary := "No target disk detected"
	if len(cfg.SystemDisks) == 1 {
		if cfg.InstallMode == "btrfs" {
			sysSummary = fmt.Sprintf("Single-disk Btrfs + Snapper (%s — %.1f GB)", cfg.SystemDisks[0], float64(primaryMB)/1024.0)
		} else {
			sysSummary = fmt.Sprintf("Single Disk (%s — %.1f GB)", cfg.SystemDisks[0], float64(primaryMB)/1024.0)
		}
	} else if len(cfg.SystemDisks) >= 2 {
		if cfg.InstallMode == "zbm" {
			sysSummary = fmt.Sprintf("ZFS Mirror across %d Disks (%s)", len(cfg.SystemDisks), strings.Join(cfg.SystemDisks, ", "))
		} else if cfg.InstallMode == "btrfs" {
			sysSummary = fmt.Sprintf("Btrfs RAID-1 Mirror across %d Disks (%s)", len(cfg.SystemDisks), strings.Join(cfg.SystemDisks, ", "))
		} else {
			sysSummary = fmt.Sprintf("RAID-1 Mirror across %d Disks (%s)", len(cfg.SystemDisks), strings.Join(cfg.SystemDisks, ", "))
		}
	}

	layout := ComputePartitionLayout(primaryMB, *cfg)
	zfsSummary := "Unified on System Disk"
	if cfg.Edition == "edge-uki" {
		zfsSummary = "Disabled (Stateless RAM UKI + NoCloud cidata)"
	} else if cfg.InstallMode == "zbm" {
		if len(cfg.ZfsExtraDisks) > 0 {
			zfsSummary = fmt.Sprintf("zroot (%s) + Dedicated 'tank' (%s on %s)",
				strings.ToUpper(resolvedTopo), strings.ToUpper(resolvedTopo), strings.Join(cfg.ZfsExtraDisks, ", "))
		} else {
			zfsSummary = fmt.Sprintf("All-in-ZFS 'zroot' Pool (%.1f GB, %s, lz4)",
				float64(layout.ZfsMB)/1024.0, strings.ToUpper(resolvedTopo))
		}
	} else if cfg.InstallMode == "btrfs" {
		if len(cfg.ZfsExtraDisks) > 0 {
			zfsSummary = fmt.Sprintf("Dedicated 'tank' Pool (%s across %s)",
				strings.ToUpper(resolvedTopo), strings.Join(cfg.ZfsExtraDisks, ", "))
		} else {
			zfsSummary = "Not used (unified Btrfs + Snapper root volume)"
		}
	} else {
		if len(cfg.ZfsExtraDisks) > 0 {
			zfsSummary = fmt.Sprintf("Dedicated 'tank' Pool (%s across %s)",
				strings.ToUpper(resolvedTopo), strings.Join(cfg.ZfsExtraDisks, ", "))
		} else if layout.ZfsMB > 0 {
			zfsSummary = fmt.Sprintf("Pool 'tank' on System Disk (%.1f GB, %s)",
				float64(layout.ZfsMB)/1024.0, strings.ToUpper(resolvedTopo))
		} else {
			zfsSummary = "100% OS & Persistent Data (No ZFS partition)"
		}
	}

	slotNote := fmt.Sprintf("%d GB per A/B Slot (%s)", cfg.SlotMB/1024, cfg.RootFSType)
	if cfg.Edition == "edge-uki" {
		if cfg.InstallMode == "uki-dual-esp" {
			slotNote = fmt.Sprintf("3-Part Dual-ESP (AXON_ESP_A=%dM + AXON_ESP_B=%dM + cidata=%dM)", layout.EfiMB, layout.SlotBMB, layout.DataMB)
		} else {
			slotNote = fmt.Sprintf("2-Part Compact A/B (AXONWALL_ESP=%dM [slot-A/B + BOOTX64] + cidata=%dM)", layout.EfiMB, layout.DataMB)
		}
	} else if cfg.InstallMode == "zbm" {
		slotNote = "ZFS Boot Environments (Copy-on-Write Snapshots, No GRUB)"
	} else if cfg.InstallMode == "btrfs" {
		slotNote = fmt.Sprintf("Btrfs + Snapper Subvolumes (@, @snapshots, @var_log — %.1f GB, zstd:1)", float64(layout.BtrfsMB)/1024.0)
	} else if cfg.InstallMode == "rolling" {
		slotNote = fmt.Sprintf("Single Root Partition (%s)", cfg.RootFSType)
	}

	var notes []string
	notes = append(notes, fmt.Sprintf("Evaluated %d storage device(s), %d MB RAM, %s firmware", len(disks), ramMB, fwMode))
	if len(cfg.SystemDisks) >= 2 {
		notes = append(notes, fmt.Sprintf("Auto-configured %d-disk OS redundancy (%s)", len(cfg.SystemDisks), strings.Join(cfg.SystemDisks, " + ")))
	}
	if len(cfg.ZfsExtraDisks) > 0 {
		notes = append(notes, fmt.Sprintf("Auto-tiered %d dedicated data disk(s) into OpenZFS pool 'tank' (%s)", len(cfg.ZfsExtraDisks), strings.ToUpper(resolvedTopo)))
	}
	if tpm {
		notes = append(notes, "Hardware TPM 2.0 detected (PCR 0+2+7 auto-unlock ready if LUKS2 enabled)")
	}
	if len(cfg.SystemDisks) > 0 && diskHasPrecreatedAxonwallPartitions(cfg.SystemDisks[0]) {
		notes = append(notes, fmt.Sprintf("Pre-partitioned EluvixOS layout detected on %s (press [X] to preserve existing partitions)", cfg.SystemDisks[0]))
	}
	if hasNonEmpty, hasAxonwall, hasOtherOS, diskWarnings := SummarizeTargetDiskWarnings(disks, *cfg); hasNonEmpty {
		prefix := "NON-EMPTY DISK"
		if hasAxonwall {
			prefix = "EXISTING ELUVIXOS DETECTED"
		} else if hasOtherOS {
			prefix = "EXISTING OS DETECTED"
		}
		for _, w := range diskWarnings {
			notes = append(notes, fmt.Sprintf("%s: %s", prefix, w))
		}
	}
	if cfg.Edition == "k3s-storage" {
		effArc := cfg.ZfsArcMaxMB
		if effArc <= 0 {
			effArc = ComputeDefaultZfsArcMaxMB(ramMB)
		}
		roleDesc := "Standalone SQLite Server + OpenEBS ZFS-LocalPV"
		if cfg.K3sRole == "agent" {
			roleDesc = "Cluster Storage Worker Agent"
		}
		notes = append(notes, fmt.Sprintf("K3s Storage Host: %s | OpenZFS ARC Cap: %d MiB", roleDesc, effArc))
	}

	return HardwareEvaluation{
		TotalRAMMB:        ramMB,
		FirmwareMode:      fwMode,
		HasTPM2:           tpm,
		DiskCount:         len(disks),
		SystemDiskSummary: sysSummary,
		ZfsPoolSummary:    zfsSummary,
		SlotSizingNote:    slotNote,
		EvaluationNotes:   notes,
	}
}

// EvaluateHardwareProfile inspects candidate disks, RAM, UEFI/BIOS, and TPM 2.0,
// applies optimal defaults to cfg, and returns a human-readable HardwareEvaluation summary.
func EvaluateHardwareProfile(disks []DiskDevice, cfg *InstallerConfig) ([]DiskDevice, HardwareEvaluation) {
	evaluatedDisks := AutoAssignDiskRoles(disks)
	primaryMB := syncDiskRolesAndConfig(evaluatedDisks, cfg)

	cfg.LuksTPM2 = hasTPM2Device()

	recGB := recommendedSlotGBForDiskMB(primaryMB)
	if cfg.Edition == "k3s-storage" && primaryMB < 102400 && recGB > 4 {
		recGB = 4
	}
	if cfg.InstallMode == "zbm" || cfg.InstallMode == "btrfs" {
		cfg.SlotMB = 0
	} else {
		cfg.SlotMB = recGB * 1024
		normalizeSlotMBForMode(cfg, recGB, primaryMB)
		if cfg.Edition == "k3s-storage" && primaryMB < 102400 && cfg.InstallMode != "rolling" && cfg.SlotMB > 4096 {
			cfg.SlotMB = 4096
		}
	}

	// Evaluate ZFS allocation and topology
	if len(cfg.ZfsExtraDisks) > 0 && cfg.InstallMode != "zbm" && cfg.InstallMode != "btrfs" {
		cfg.ZfsAllocMode = "none"
	} else if cfg.Edition == "k3s-storage" && len(cfg.ZfsExtraDisks) == 0 && cfg.InstallMode != "zbm" && cfg.InstallMode != "btrfs" {
		cfg.ZfsAllocMode = "remainder"
	} else if cfg.ZfsAllocMode == "" {
		cfg.ZfsAllocMode = "remainder"
	}
	if cfg.ZfsTopology == "" || cfg.ZfsTopology == "auto" {
		cfg.ZfsTopology = "auto"
	}
	if cfg.Edition == "k3s-storage" && cfg.K3sRole == "" {
		cfg.K3sRole = "server"
	}

	return evaluatedDisks, RefreshHardwareEval(evaluatedDisks, cfg)
}

// syncDiskRolesAndConfig synchronizes DiskDevice roles into InstallerConfig disk slices.
func syncDiskRolesAndConfig(disks []DiskDevice, cfg *InstallerConfig) (primaryMB int) {
	primaryMB = 32768
	var sysDisks, dataDisks, slogDisks, l2arcDisks, spareDisks []string
	for i := range disks {
		d := &disks[i]
		if d.Role == "" {
			if d.SystemDisk {
				d.Role = "system"
			} else if d.ZfsExtra {
				d.Role = "zfs-data"
			} else {
				d.Role = "none"
			}
		}
		d.SystemDisk = d.Role == "system"
		d.ZfsExtra = d.Role == "zfs-data"

		switch d.Role {
		case "system":
			sysDisks = append(sysDisks, d.Path)
			if len(sysDisks) == 1 && d.SizeMB > 0 {
				primaryMB = d.SizeMB
			}
		case "zfs-data":
			dataDisks = append(dataDisks, d.Path)
		case "zfs-slog":
			slogDisks = append(slogDisks, d.Path)
		case "zfs-l2arc":
			l2arcDisks = append(l2arcDisks, d.Path)
		case "zfs-spare":
			spareDisks = append(spareDisks, d.Path)
		}
	}
	cfg.SystemDisks = sysDisks
	cfg.ZfsExtraDisks = dataDisks
	cfg.ZfsSlogDisks = slogDisks
	cfg.ZfsL2arcDisks = l2arcDisks
	cfg.ZfsSpareDisks = spareDisks
	return primaryMB
}

// ValidatePartitionLayoutFit ensures the requested EFI + A/B slot + log
// partitions do not overflow the target disk before leaving at least 1024 MiB
// for persistent data.
func ValidatePartitionLayoutFit(diskMB int, cfg InstallerConfig) error {
	if diskMB <= 0 {
		return fmt.Errorf("no valid primary system disk size (%d MiB)", diskMB)
	}
	if len(cfg.CustomPartitions) > 0 {
		return ValidateCustomPartitions(diskMB, cfg.InstallMode, cfg.CustomPartitions)
	}
	if cfg.Edition == "edge-uki" || cfg.InstallMode == "uki-compact" || cfg.InstallMode == "uki-dual-esp" {
		if cfg.InstallMode == "uki-dual-esp" {
			if diskMB < 1024 {
				return fmt.Errorf("Dual-ESP A/B UKI layout (ESP-A + ESP-B + cidata) requires >= 1024 MiB, disk has %d MiB", diskMB)
			}
			return nil
		}
		if diskMB < 512 {
			return fmt.Errorf("Compact A/B UKI layout (ESP + cidata) requires >= 512 MiB, disk has %d MiB", diskMB)
		}
		return nil
	}
	if cfg.InstallMode == "btrfs" {
		efiMB := 512
		dataMB := 0
		if cfg.LuksEnabled {
			dataMB = 4096
		}
		swapMB := computeAutoSwapMB(cfg, diskMB)
		btrfsMB := diskMB - efiMB - dataMB - swapMB - 16
		if btrfsMB < 6144 {
			return fmt.Errorf(
				"partition layout overflows disk capacity: EFI (%d MiB) + Swap (%d MiB) + LUKS data (%d MiB) + 6144 MiB min Btrfs root requires >= %d MiB, disk has %d MiB",
				efiMB, swapMB, dataMB, efiMB+swapMB+dataMB+16+6144, diskMB,
			)
		}
		return nil
	}
	if cfg.InstallMode == "zbm" {
		efiMB := 512
		dataMB := 0
		if cfg.LuksEnabled {
			dataMB = 4096
		}
		swapMB := computeAutoSwapMB(cfg, diskMB)
		zfsMB := diskMB - efiMB - dataMB - swapMB - 16
		if zfsMB < 4096 {
			return fmt.Errorf(
				"partition layout overflows disk capacity: EFI (%d MiB) + Swap (%d MiB) + LUKS data (%d MiB) + 4096 MiB min ZFS zroot requires >= %d MiB, disk has %d MiB",
				efiMB, swapMB, dataMB, efiMB+swapMB+dataMB+16+4096, diskMB,
			)
		}
		return nil
	}
	efiMB := 260
	slotAMB := cfg.SlotMB
	if slotAMB < 2048 {
		slotAMB = 4096
	}
	slotBMB := 0
	if cfg.InstallMode == "ab" {
		slotBMB = slotAMB
	}
	logsMB := 0
	if cfg.LogsEnabled && cfg.LogsGB >= 1 {
		logsMB = cfg.LogsGB * 1024
	}
	usedBeforeData := efiMB + slotAMB + slotBMB + logsMB + 16
	if usedBeforeData+1024 > diskMB {
		return fmt.Errorf(
			"partition layout overflows disk capacity: EFI (%d MiB) + OS slots (%d MiB) + logs (%d MiB) + 1024 MiB min data requires >= %d MiB, disk has %d MiB",
			efiMB, slotAMB+slotBMB, logsMB, usedBeforeData+1024, diskMB,
		)
	}
	return nil
}

// ComputePartitionLayout calculates the exact partition sizes in MiB for the given disk capacity and config.
func ComputePartitionLayout(diskMB int, cfg InstallerConfig) PartitionLayout {
	if diskMB <= 0 {
		diskMB = 32768
	}
	if cfg.Edition == "edge-uki" || cfg.InstallMode == "uki-compact" || cfg.InstallMode == "uki-dual-esp" {
		if cfg.InstallMode == "uki-dual-esp" {
			espEach := 512
			if diskMB < 1536 {
				espEach = 384
			}
			cidataMB := diskMB - (espEach * 2) - 16
			if cidataMB < 128 {
				cidataMB = 128
			}
			return PartitionLayout{
				TotalMB: diskMB,
				EfiMB:   espEach, // ESP-A
				SlotBMB: espEach, // ESP-B
				DataMB:  cidataMB,
			}
		}
		espMB := 512
		if diskMB < 1024 {
			espMB = 320
		}
		cidataMB := diskMB - espMB - 16
		if cidataMB < 128 {
			cidataMB = 128
		}
		return PartitionLayout{
			TotalMB: diskMB,
			EfiMB:   espMB,
			DataMB:  cidataMB,
		}
	}
	if cfg.InstallMode == "zbm" {
		efiMB := 512
		logsMB := 0
		swapMB := computeAutoSwapMB(cfg, diskMB)
		remMB := diskMB - efiMB - swapMB - 16
		if remMB < 1024 {
			remMB = 1024
		}
		dataMB := 0
		zfsMB := remMB
		tankMB := 0
		if cfg.LuksEnabled {
			dataMB = 4096
			if remMB > 6144 {
				zfsMB = remMB - dataMB
			} else {
				dataMB = remMB / 2
				zfsMB = remMB - dataMB
			}
		}
		if shouldUseLargeDiskTailSplit(cfg, diskMB) {
			rootMB := 65536
			if cfg.RootGB > 0 {
				rootMB = cfg.RootGB * 1024
			}
			avail := remMB - dataMB
			if avail > rootMB+1024 {
				zfsMB = rootMB
				tankMB = avail - rootMB
			}
		}
		return PartitionLayout{
			TotalMB: diskMB,
			EfiMB:   efiMB,
			SlotAMB: 0,
			SlotBMB: 0,
			LogsMB:  logsMB,
			SwapMB:  swapMB,
			DataMB:  dataMB,
			ZfsMB:   zfsMB,
			TankMB:  tankMB,
		}
	}
	if cfg.InstallMode == "btrfs" {
		efiMB := 512
		swapMB := computeAutoSwapMB(cfg, diskMB)
		remMB := diskMB - efiMB - swapMB - 16
		if remMB < 1024 {
			remMB = 1024
		}
		dataMB := 0
		btrfsMB := remMB
		tankMB := 0
		if cfg.LuksEnabled {
			dataMB = 4096
			if remMB > 6144 {
				btrfsMB = remMB - dataMB
			} else {
				dataMB = remMB / 2
				btrfsMB = remMB - dataMB
			}
		}
		if shouldUseLargeDiskTailSplit(cfg, diskMB) {
			rootMB := 65536
			if cfg.RootGB > 0 {
				rootMB = cfg.RootGB * 1024
			}
			avail := remMB - dataMB
			if avail > rootMB+1024 {
				btrfsMB = rootMB
				tankMB = avail - rootMB
			}
		}
		return PartitionLayout{
			TotalMB: diskMB,
			EfiMB:   efiMB,
			SlotAMB: 0,
			SlotBMB: 0,
			LogsMB:  0,
			SwapMB:  swapMB,
			DataMB:  dataMB,
			ZfsMB:   0,
			BtrfsMB: btrfsMB,
			TankMB:  tankMB,
		}
	}

	efiMB := 260
	slotAMB := cfg.SlotMB
	if slotAMB < 2048 {
		slotAMB = 4096
	}
	slotBMB := 0
	if cfg.InstallMode == "ab" {
		slotBMB = slotAMB
	}
	logsMB := 0
	if cfg.LogsEnabled && cfg.LogsGB >= 1 {
		logsMB = cfg.LogsGB * 1024
	}

	usedBeforeData := efiMB + slotAMB + slotBMB + logsMB + 16
	remMB := diskMB - usedBeforeData
	if remMB < 1024 {
		remMB = 1024
	}

	dataMB := remMB
	zfsMB := 0

	switch cfg.ZfsAllocMode {
	case "split":
		dataMB = remMB / 2
		zfsMB = remMB - dataMB
	case "custom":
		if cfg.CustomZfsGB >= 1 {
			zfsMB = cfg.CustomZfsGB * 1024
			if zfsMB > remMB-2048 {
				zfsMB = remMB - 2048
			}
			if zfsMB < 0 {
				zfsMB = 0
			}
			dataMB = remMB - zfsMB
		}
	case "none":
		zfsMB = 0
		dataMB = remMB
	default: // "remainder"
		if remMB > 10240 {
			if cfg.Edition == "k3s-storage" {
				dataMB = 4096
			} else {
				dataMB = 8192
			}
			zfsMB = remMB - dataMB
		} else if remMB > 4096 {
			dataMB = 2048
			zfsMB = remMB - dataMB
		} else {
			zfsMB = 0
			dataMB = remMB
		}
	}

	return PartitionLayout{
		TotalMB: diskMB,
		EfiMB:   efiMB,
		SlotAMB: slotAMB,
		SlotBMB: slotBMB,
		LogsMB:  logsMB,
		DataMB:  dataMB,
		ZfsMB:   zfsMB,
	}
}

// RenderPartitionBar returns an ANSI-colored visual bar chart and legend for the partition layout.
func RenderPartitionBar(layout PartitionLayout, cfg InstallerConfig, width int) string {
	if len(cfg.CustomPartitions) > 0 {
		return RenderCustomPartitionBar(layout.TotalMB, cfg.CustomPartitions, width)
	}
	if width < 24 {
		width = 60
	}
	total := layout.EfiMB + layout.SlotAMB + layout.SlotBMB + layout.LogsMB + layout.SwapMB + layout.DataMB + layout.ZfsMB + layout.BtrfsMB + layout.TankMB
	if total <= 0 {
		total = 1
	}

	type seg struct {
		label string
		mb    int
		color string
		char  string
	}
	segments := []seg{
		{label: func() string {
			if cfg.InstallMode == "zbm" {
				return "ZBM-EFI"
			}
			if cfg.InstallMode == "uki-dual-esp" {
				return "ESP-A (Slot A)"
			}
			if cfg.Edition == "edge-uki" || cfg.InstallMode == "uki-compact" {
				return "ESP (Slot A+B)"
			}
			return "EFI"
		}(), mb: layout.EfiMB, color: colorBlue + colorBold, char: "█"},
	}
	if layout.SlotAMB > 0 {
		slotALabel := "Slot A"
		if cfg.InstallMode == "rolling" {
			slotALabel = "Root OS"
		}
		segments = append(segments, seg{label: slotALabel, mb: layout.SlotAMB, color: colorEmerald + colorBold, char: "█"})
	}
	if layout.SlotBMB > 0 {
		slotBLabel := "Slot B"
		if cfg.InstallMode == "uki-dual-esp" {
			slotBLabel = "ESP-B (Slot B)"
		}
		segments = append(segments, seg{label: slotBLabel, mb: layout.SlotBMB, color: colorCyan + colorBold, char: "█"})
	}
	if layout.LogsMB > 0 && cfg.InstallMode != "zbm" && cfg.InstallMode != "btrfs" {
		segments = append(segments, seg{label: "Logs", mb: layout.LogsMB, color: colorYellow + colorBold, char: "█"})
	}
	if layout.SwapMB > 0 {
		segments = append(segments, seg{label: "Swap", mb: layout.SwapMB, color: colorYellow + colorBold, char: "█"})
	}
	if layout.DataMB > 0 {
		dataLabel := "Data"
		if cfg.Edition == "edge-uki" || cfg.InstallMode == "uki-compact" || cfg.InstallMode == "uki-dual-esp" {
			dataLabel = "cidata (Seed)"
		} else if cfg.LuksEnabled {
			dataLabel = "Data[LUKS2]"
		}
		segments = append(segments, seg{label: dataLabel, mb: layout.DataMB, color: colorMagenta + colorBold, char: "█"})
	}
	if layout.BtrfsMB > 0 {
		segments = append(segments, seg{label: "Btrfs:@+Snapper", mb: layout.BtrfsMB, color: colorCyan + colorBold, char: "█"})
	}
	if layout.ZfsMB > 0 {
		poolName := "ZFS:tank"
		if cfg.InstallMode == "zbm" {
			poolName = "ZFS:zroot"
		}
		segments = append(segments, seg{label: poolName, mb: layout.ZfsMB, color: colorEmerald + colorBold, char: "█"})
	}
	if layout.TankMB > 0 {
		tankLabel := "ZFS:tank"
		switch normalizeTailPoolMode(cfg.TailMode) {
		case "btrfs-data":
			tankLabel = "Btrfs:/mnt/tank"
		case "ext4-data":
			tankLabel = "ext4:/mnt/tank"
		case "xfs-data":
			tankLabel = "XFS:/mnt/tank"
		case "raw-partition":
			tankLabel = "Raw:tail"
		}
		segments = append(segments, seg{label: tankLabel, mb: layout.TankMB, color: colorGreen + colorBold, char: "█"})
	}

	// Allocate character cells proportionally, guaranteeing at least 2 chars per active segment
	counts := make([]int, len(segments))
	usedCells := 0
	for i, s := range segments {
		c := (s.mb * width) / total
		if c < 2 {
			c = 2
		}
		counts[i] = c
		usedCells += c
	}
	// Adjust segments so total width matches exactly while keeping each segment >= 2
	diff := width - usedCells
	if diff > 0 {
		maxIdx := 0
		for i := range segments {
			if counts[i] > counts[maxIdx] {
				maxIdx = i
			}
		}
		counts[maxIdx] += diff
	} else {
		for diff < 0 {
			maxIdx := -1
			for i := range segments {
				if counts[i] > 2 && (maxIdx == -1 || counts[i] > counts[maxIdx]) {
					maxIdx = i
				}
			}
			if maxIdx == -1 {
				break
			}
			counts[maxIdx]--
			diff++
		}
	}

	var sb strings.Builder
	sb.WriteString("  [")
	for i, s := range segments {
		sb.WriteString(s.color)
		sb.WriteString(strings.Repeat(s.char, counts[i]))
		sb.WriteString(colorReset)
	}
	sb.WriteString("]\n  ")

	for i, s := range segments {
		if i > 0 {
			sb.WriteString("  ")
		}
		sizeStr := fmt.Sprintf("%.1fG", float64(s.mb)/1024.0)
		if s.mb < 1024 {
			sizeStr = fmt.Sprintf("%dM", s.mb)
		}
		sb.WriteString(fmt.Sprintf("%s■%s %s (%s)", s.color, colorReset, s.label, sizeStr))
	}
	return sb.String()
}

// shellQuote safely single-quotes a string for POSIX shell sourcing.
func shellQuote(val string) string {
	return "'" + strings.ReplaceAll(val, "'", "'\"'\"'") + "'"
}

// FormatInstallerConfig serializes InstallerConfig into key=value format for axonwall-install --apply-config.
func FormatInstallerConfig(cfg InstallerConfig) string {
	logsEnabled := 0
	if cfg.LogsEnabled {
		logsEnabled = 1
	}
	luksEnabled := 0
	if cfg.LuksEnabled {
		luksEnabled = 1
	}
	luksTPM2 := 0
	if cfg.LuksTPM2 {
		luksTPM2 = 1
	}
	keepParts := 0
	if cfg.KeepPartitions || cfg.SelectivePartitions {
		keepParts = 1
	}

	edition := cfg.Edition
	if edition == "" {
		edition = "axonwall"
	}
	k3sRole := cfg.K3sRole
	if k3sRole == "" {
		k3sRole = "server"
	}

	lines := []string{
		"# EluvixOS Next-Gen Installer Configuration",
		fmt.Sprintf("INSTALL_EDITION=%s", shellQuote(edition)),
		fmt.Sprintf("SYSTEM_DISKS=%s", shellQuote(strings.Join(cfg.SystemDisks, " "))),
		fmt.Sprintf("INSTALL_MODE=%s", shellQuote(cfg.InstallMode)),
		fmt.Sprintf("KEEP_PARTITIONS=%d", keepParts),
		fmt.Sprintf("SLOT_MB=%d", cfg.SlotMB),
		fmt.Sprintf("ROOT_FSTYPE=%s", shellQuote(cfg.RootFSType)),
		fmt.Sprintf("DATA_FSTYPE=%s", shellQuote(cfg.DataFSType)),
		fmt.Sprintf("ZFS_ALLOC_MODE=%s", shellQuote(cfg.ZfsAllocMode)),
		fmt.Sprintf("CUSTOM_ZFS_GB=%d", cfg.CustomZfsGB),
		fmt.Sprintf("ZFS_EXTRA_DISKS=%s", shellQuote(strings.Join(cfg.ZfsExtraDisks, " "))),
		fmt.Sprintf("ZFS_SLOG_DISKS=%s", shellQuote(strings.Join(cfg.ZfsSlogDisks, " "))),
		fmt.Sprintf("ZFS_L2ARC_DISKS=%s", shellQuote(strings.Join(cfg.ZfsL2arcDisks, " "))),
		fmt.Sprintf("ZFS_SPARE_DISKS=%s", shellQuote(strings.Join(cfg.ZfsSpareDisks, " "))),
		fmt.Sprintf("ZFS_RAID_TOPOLOGY=%s", shellQuote(cfg.ZfsTopology)),
		fmt.Sprintf("LOGS_ENABLED=%d", logsEnabled),
		fmt.Sprintf("LOGS_GB=%d", cfg.LogsGB),
		fmt.Sprintf("LOGS_FSTYPE=%s", shellQuote(cfg.LogsFSType)),
		fmt.Sprintf("LUKS_ENABLED=%d", luksEnabled),
		fmt.Sprintf("LUKS_TPM2=%d", luksTPM2),
		fmt.Sprintf("LUKS_PASSPHRASE=%s", shellQuote(cfg.LuksPassphrase)),
		fmt.Sprintf("HOSTNAME_OVERRIDE=%s", shellQuote(cfg.Hostname)),
		fmt.Sprintf("ADMIN_USER=%s", shellQuote(cfg.AdminUser)),
		fmt.Sprintf("ADMIN_PASSWORD=%s", shellQuote(cfg.AdminPassword)),
		fmt.Sprintf("K3S_ROLE=%s", shellQuote(k3sRole)),
		fmt.Sprintf("K3S_SERVER_URL=%s", shellQuote(cfg.K3sServerURL)),
		fmt.Sprintf("K3S_JOIN_TOKEN=%s", shellQuote(cfg.K3sJoinToken)),
		fmt.Sprintf("K3S_PAIR_BUNDLE_PATH=%s", shellQuote(cfg.K3sPairBundlePath)),
		fmt.Sprintf("ZFS_ARC_MAX_MB=%d", cfg.ZfsArcMaxMB),
		fmt.Sprintf("ROOT_SIZE_GB=%d", cfg.RootGB),
		fmt.Sprintf("SWAP_SIZE_GB=%d", cfg.SwapGB),
		fmt.Sprintf("TAIL_POOL_MODE=%s", shellQuote(normalizeTailPoolMode(cfg.TailMode))),
	}
	if cfg.AdminGitHubUser != "" {
		lines = append(lines, fmt.Sprintf("ADMIN_GITHUB_USER=%s", shellQuote(cfg.AdminGitHubUser)))
	}
	if len(cfg.AdminSSHKeys) > 0 {
		encodedKeys := base64.StdEncoding.EncodeToString([]byte(strings.Join(cfg.AdminSSHKeys, "\n") + "\n"))
		lines = append(lines, fmt.Sprintf("ADMIN_SSH_KEYS_B64=%s", shellQuote(encodedKeys)))
	}
	if cfg.LDAPEnabled {
		ldapMode := strings.ToLower(strings.TrimSpace(cfg.LDAPMode))
		if ldapMode == "" {
			ldapMode = "embedded"
		}
		ldapSchema := strings.ToLower(strings.TrimSpace(cfg.LDAPSchema))
		if ldapSchema == "" {
			ldapSchema = "rfc2307"
		}
		lines = append(lines,
			"LDAP_PROVISION_ENABLED=1",
			fmt.Sprintf("LDAP_MODE=%s", shellQuote(ldapMode)),
			fmt.Sprintf("LDAP_DOMAIN=%s", shellQuote(cfg.LDAPDomain)),
			fmt.Sprintf("LDAP_URI=%s", shellQuote(cfg.LDAPURI)),
			fmt.Sprintf("LDAP_BASE_DN=%s", shellQuote(cfg.LDAPBaseDN)),
			fmt.Sprintf("LDAP_SCHEMA=%s", shellQuote(ldapSchema)),
			fmt.Sprintf("LDAP_BIND_DN=%s", shellQuote(cfg.LDAPBindDN)),
			fmt.Sprintf("LDAP_BIND_PASSWORD=%s", shellQuote(cfg.LDAPBindPassword)),
			fmt.Sprintf("LDAP_CA_CERT_PATH=%s", shellQuote(cfg.LDAPCACertPath)),
		)
	}
	if cfg.HostRAMMB > 0 {
		lines = append(lines, fmt.Sprintf("HOST_RAM_MB=%d", cfg.HostRAMMB))
	}
	if len(cfg.CustomPartitions) > 0 {
		lines = append(lines,
			"CUSTOM_PARTITIONS_ENABLED=1",
			fmt.Sprintf("CUSTOM_PARTITION_SPEC=%s", shellQuote(SerializeCustomPartitionSpec(cfg.CustomPartitions))),
		)
	}
	if cfg.K3sPairServer != "" {
		lines = append(lines, fmt.Sprintf("K3S_PAIR_SERVER=%s", shellQuote(cfg.K3sPairServer)))
	}
	if edition == "edge-uki" {
		sku := cfg.UkiSku
		if sku == "" {
			sku = "sku-vm-virtio"
		}
		srcMode := cfg.UkiSourceMode
		if srcMode == "" {
			srcMode = "network"
		}
		lines = append(lines,
			fmt.Sprintf("UKI_SKU=%s", shellQuote(sku)),
			fmt.Sprintf("UKI_SOURCE_MODE=%s", shellQuote(srcMode)),
			fmt.Sprintf("UKI_SOURCE_PATH=%s", shellQuote(cfg.UkiSourcePath)),
			fmt.Sprintf("UKI_DOWNLOAD_URL=%s", shellQuote(cfg.UkiDownloadURL)),
			fmt.Sprintf("UKI_EXPECTED_SHA256=%s", shellQuote(cfg.UkiExpectedSHA256)),
			fmt.Sprintf("UKI_PAIR_BUNDLE_PATH=%s", shellQuote(cfg.UkiPairBundlePath)),
		)
	}
	if cfg.SelectivePartitions {
		espMode := cfg.SelectiveESPMode
		if espMode == "" {
			espMode = string(SelectiveESPReuse)
		}
		lines = append(lines,
			"SELECTIVE_PARTITIONS=1",
			fmt.Sprintf("ESP_MODE=%s", shellQuote(espMode)),
			fmt.Sprintf("ESP_PARTITION=%s", shellQuote(cfg.SelectiveESPPartition)),
			fmt.Sprintf("SELECTIVE_CONFIRM=%s", shellQuote(cfg.SelectiveConfirm)),
		)
		if cfg.SelectiveAllowUnlabeled {
			lines = append(lines, "SELECTIVE_ALLOW_UNLABELED=1")
		}
		roleVar := map[SelectiveRole]string{
			SelectiveRoleRootA: "TARGET_ROOT_A_PARTITION",
			SelectiveRoleRootB: "TARGET_ROOT_B_PARTITION",
			SelectiveRoleData:  "TARGET_DATA_PARTITION",
			SelectiveRoleLogs:  "TARGET_LOGS_PARTITION",
			SelectiveRoleZFS:   "TARGET_ZFS_PARTITION",
		}
		for _, t := range cfg.SelectiveTargets {
			if v, ok := roleVar[t.Role]; ok {
				lines = append(lines, fmt.Sprintf("%s=%s", v, shellQuote(t.Path)))
			}
		}
	}
	if edition == "axonwall" || edition == "beaver" {
		packs := cfg.StarterPacks
		if edition == "beaver" && len(normalizeStarterPacks(packs)) == 0 {
			packs = []string{"beaver-log-server"}
		}
		if normalized := normalizeStarterPacks(packs); len(normalized) > 0 {
			lines = append(lines, fmt.Sprintf("INSTALL_STARTER_PACKS=%s", shellQuote(strings.Join(normalized, ","))))
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

// redactDiagnosticsSecrets ensures plaintext passphrases, passwords, and cluster join tokens
// never leak into exported or HTTP-shipped installer diagnostics bundles.
func redactDiagnosticsSecrets(s string, cfg InstallerConfig) string {
	for _, secret := range []string{cfg.AdminPassword, cfg.LuksPassphrase, cfg.K3sJoinToken, cfg.LDAPBindPassword} {
		if secret != "" {
			s = strings.ReplaceAll(s, secret, "[REDACTED]")
			s = strings.ReplaceAll(s, shellQuote(secret), "'[REDACTED]'")
		}
	}
	return s
}

// readRawKey reads a single keypress or ANSI arrow escape sequence using non-canonical stty mode.
// C-H11: restores stty on SIGINT/SIGTERM (mirroring readPassword) and returns "EOF" on io.EOF /
// read error so TUI event loops exit cleanly instead of busy-looping on a closed PTY.
func readRawKey() string {
	rawCmd := exec.Command("stty", "-icanon", "-echo", "min", "1", "time", "0")
	rawCmd.Stdin = os.Stdin
	_ = rawCmd.Run()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	stopSig := make(chan struct{})
	restoreStty := func() {
		saneCmd := exec.Command("stty", "icanon", "echo")
		saneCmd.Stdin = os.Stdin
		_ = saneCmd.Run()
	}
	defer func() {
		close(stopSig)
		signal.Stop(sigChan)
		restoreStty()
	}()

	go func() {
		select {
		case <-sigChan:
			restoreStty()
			fmt.Println()
			os.Exit(130)
		case <-stopSig:
			return
		}
	}()

	buf := make([]byte, 8)
	n, err := os.Stdin.Read(buf)
	if err != nil || n == 0 {
		return "EOF"
	}
	s := string(buf[:n])
	switch {
	case s == "\x1b[A" || s == "\x1bOA":
		return "UP"
	case s == "\x1b[B" || s == "\x1bOB":
		return "DOWN"
	case s == "\x1b[C" || s == "\x1bOC":
		return "RIGHT"
	case s == "\x1b[D" || s == "\x1bOD":
		return "LEFT"
	case s == "\x1b[5~":
		return "PGUP"
	case s == "\x1b[6~":
		return "PGDN"
	case s == "\f":
		return "REDRAW"
	case s == "\r" || s == "\n":
		return "ENTER"
	case s == " ":
		return "SPACE"
	case s == "\x1b":
		return "ESC"
	case s == "\x7f" || s == "\b":
		return "BACKSPACE"
	default:
		return strings.ToUpper(strings.TrimSpace(s))
	}
}

var (
	consoleCaptureOnce sync.Once
	consoleMasterPTY   *os.File
)

// openLinuxPTY allocates a master/slave PTY pair using /dev/ptmx and TIOCGPTN/TIOCSPTLCK ioctls.
func openLinuxPTY() (*os.File, *os.File, error) {
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	var unlock int32 = 0
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), uintptr(syscall.TIOCSPTLCK), uintptr(unsafe.Pointer(&unlock)))
	if errno != 0 {
		_ = master.Close()
		return nil, nil, errno
	}
	var ptyNum uint32
	_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), uintptr(syscall.TIOCGPTN), uintptr(unsafe.Pointer(&ptyNum)))
	if errno != 0 {
		_ = master.Close()
		return nil, nil, errno
	}
	slavePath := fmt.Sprintf("/dev/pts/%d", ptyNum)
	slave, err := os.OpenFile(slavePath, os.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		_ = master.Close()
		return nil, nil, err
	}
	return master, slave, nil
}

// suppressConsoleNoise intercepts all /dev/console writes (including cloud-init,
// background systemd services, udev, and kernel printk) via the Linux TIOCCONS ioctl
// onto a hidden capture PTY, and drains every byte into /var/log/eluvixos-console-capture.log.
// This guarantees zero raw garbage output ever bleeds onto /dev/tty1 while the TUI runs.
func isPhysicalConsoleTTYPath(ttyPath string) bool {
	ttyPath = strings.TrimSpace(ttyPath)
	if ttyPath == "/dev/console" {
		return true
	}
	for _, pfx := range []string{"/dev/ttyS", "/dev/ttyAMA", "/dev/ttyUSB"} {
		if strings.HasPrefix(ttyPath, pfx) && len(ttyPath) > len(pfx) {
			return true
		}
	}
	if strings.HasPrefix(ttyPath, "/dev/tty") {
		rest := strings.TrimPrefix(ttyPath, "/dev/tty")
		if rest == "" {
			return false
		}
		for i := 0; i < len(rest); i++ {
			if rest[i] < '0' || rest[i] > '9' {
				return false
			}
		}
		return true
	}
	return false
}

func isPhysicalConsoleTTY() bool {
	ttyPath, err := os.Readlink("/proc/self/fd/0")
	if err != nil {
		return false
	}
	return isPhysicalConsoleTTYPath(ttyPath)
}

func suppressConsoleNoise() {
	if !isPhysicalConsoleTTY() {
		return
	}
	_ = os.WriteFile("/proc/sys/kernel/printk", []byte("1\t4\t1\t7\n"), 0644)
	_ = exec.Command("dmesg", "-n", "1").Run()
	if os.Geteuid() == 0 {
		// SIGRTMIN+21 (signal 55 on Linux x86_64/arm64) instructs PID 1 (systemd)
		// to disable ShowStatus console output immediately.
		_ = syscall.Kill(1, syscall.Signal(55))
	}

	consoleCaptureOnce.Do(func() {
		if os.Geteuid() != 0 {
			return
		}
		master, slave, err := openLinuxPTY()
		if err != nil {
			// Fallback: redirect /dev/console to /dev/tty12 if PTY allocation is unavailable
			if tty12, tErr := os.OpenFile("/dev/tty12", os.O_RDWR|syscall.O_NOCTTY, 0); tErr == nil {
				_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, tty12.Fd(), uintptr(syscall.TIOCCONS), 0)
				_ = tty12.Close()
			}
			return
		}
		// TIOCCONS redirects all kernel /dev/console and /dev/tty0 output to slave PTY!
		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, slave.Fd(), uintptr(syscall.TIOCCONS), 0)
		_ = slave.Close()
		if errno != 0 {
			_ = master.Close()
			return
		}
		consoleMasterPTY = master
		go func() {
			_ = os.MkdirAll("/var/log", 0755)
			logFile, _ := os.OpenFile("/var/log/eluvixos-console-capture.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
			defer func() {
				if logFile != nil {
					_ = logFile.Close()
				}
			}()
			buf := make([]byte, 4096)
			for {
				n, rErr := master.Read(buf)
				if n > 0 && logFile != nil {
					_, _ = logFile.Write(buf[:n])
				}
				if rErr != nil {
					return
				}
			}
		}()
	})
}

// collectCloudInitAndConsoleCaptureLines returns captured /dev/console output, cloud-init-output.log, and cloud-init.log.
func collectCloudInitAndConsoleCaptureLines() []string {
	var lines []string
	lines = append(lines, "=== Intercepted /dev/console Stream (/var/log/eluvixos-console-capture.log) ===")
	if data, err := os.ReadFile("/var/log/eluvixos-console-capture.log"); err == nil && len(strings.TrimSpace(string(data))) > 0 {
		raw := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
		if len(raw) > 120 {
			raw = raw[len(raw)-120:]
		}
		for _, l := range raw {
			lines = append(lines, "  "+strings.TrimRight(l, "\r"))
		}
	} else {
		lines = append(lines, "  (TIOCCONS interceptor active — no stray /dev/console writes captured yet)")
	}

	lines = append(lines, "")
	lines = append(lines, "=== Cloud-Init Console & Provisioning Output (/var/log/cloud-init-output.log) ===")
	if data, err := os.ReadFile("/var/log/cloud-init-output.log"); err == nil && len(strings.TrimSpace(string(data))) > 0 {
		raw := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
		if len(raw) > 150 {
			raw = raw[len(raw)-150:]
		}
		for _, l := range raw {
			lines = append(lines, "  "+strings.TrimRight(l, "\r"))
		}
	} else if jOut, err := exec.Command("journalctl", "-u", "cloud-init-local.service", "-u", "cloud-init.service", "-u", "cloud-config.service", "-u", "cloud-final.service", "-n", "100", "--no-pager", "-o", "short-iso").CombinedOutput(); err == nil && len(strings.TrimSpace(string(jOut))) > 0 {
		for _, l := range strings.Split(strings.TrimRight(string(jOut), "\n"), "\n") {
			lines = append(lines, "  "+l)
		}
	} else {
		lines = append(lines, "  (No cloud-init output recorded in this session)")
	}

	if data, err := os.ReadFile("/var/log/cloud-init.log"); err == nil && len(strings.TrimSpace(string(data))) > 0 {
		lines = append(lines, "")
		lines = append(lines, "=== Cloud-Init Detailed Log Tail (/var/log/cloud-init.log) ===")
		raw := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
		if len(raw) > 80 {
			raw = raw[len(raw)-80:]
		}
		for _, l := range raw {
			lines = append(lines, "  "+strings.TrimRight(l, "\r"))
		}
	}
	return lines
}

// ShipInstallerDiagnosticsBundle ships the full diagnostics bundle to an HTTP(S) endpoint,
// syslogserver (UDP/TCP host:port), or SCP target (user@host:/path).
var diagnosticsHTTPClient = &http.Client{Timeout: 10 * time.Second}

func ShipInstallerDiagnosticsBundle(endpoint string, cfg InstallerConfig, eval HardwareEvaluation, rawLines []string) (string, error) {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return "", fmt.Errorf("no shipping destination specified")
	}
	if strings.HasPrefix(endpoint, "-") {
		return "", fmt.Errorf("invalid shipping destination: %s", endpoint)
	}
	bundle := FormatInstallerDiagnosticsBundle(cfg, eval, rawLines)

	// Audit C10: diagnostics may only be shipped over https://. http://
	// used to be accepted, sending the bundle in plaintext.
	if strings.HasPrefix(endpoint, "http://") {
		return "", fmt.Errorf("refusing to ship diagnostics over plaintext http://; use https://")
	}
	if strings.HasPrefix(endpoint, "https://") {
		req, err := http.NewRequest("POST", endpoint, bytes.NewBufferString(bundle))
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "text/plain; charset=utf-8")
		req.Header.Set("X-Axonwall-Hostname", cfg.Hostname)
		resp, err := diagnosticsHTTPClient.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 300 {
			return "", fmt.Errorf("HTTP %d from %s", resp.StatusCode, endpoint)
		}
		return fmt.Sprintf("HTTP POST %s (%d)", endpoint, resp.StatusCode), nil
	}

	if strings.HasPrefix(endpoint, "syslog://") || strings.HasPrefix(endpoint, "udp://") || strings.HasPrefix(endpoint, "tcp://") {
		proto := "udp"
		addr := strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(endpoint, "syslog://"), "udp://"), "tcp://")
		if strings.HasPrefix(endpoint, "tcp://") {
			proto = "tcp"
		}
		host, port, splitErr := net.SplitHostPort(addr)
		if splitErr != nil {
			host = strings.Trim(addr, "[]")
			port = "514"
		}
		if host == "" || strings.HasPrefix(host, "-") || strings.HasPrefix(port, "-") {
			return "", fmt.Errorf("invalid syslog destination: %s", endpoint)
		}
		cmd := exec.Command("logger", "-n", host, "-P", port, "-t", "axonwall-installer")
		if proto == "tcp" {
			cmd.Args = append(cmd.Args, "-T")
		}
		cmd.Stdin = strings.NewReader(bundle)
		if err := cmd.Run(); err != nil {
			return "", err
		}
		return fmt.Sprintf("Syslog %s://%s", proto, net.JoinHostPort(host, port)), nil
	}

	// Default to SCP if user@host:/path or host:/path format
	saved, err := SaveInstallerDiagnosticsBundle("", cfg, eval, rawLines)
	if err != nil || len(saved) == 0 {
		return "", fmt.Errorf("failed to stage local bundle for SCP: %v", err)
	}
	// Audit C10: no more TOFU. The host key must already be trusted
	// (StrictHostKeyChecking=yes against the system known_hosts, or a
	// pinned known_hosts file via AXONWALL_DIAG_KNOWN_HOSTS); an unknown
	// host is refused rather than silently trusted on first use.
	scpArgs := []string{"-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=8"}
	if pinnedHosts := strings.TrimSpace(os.Getenv("AXONWALL_DIAG_KNOWN_HOSTS")); pinnedHosts != "" {
		scpArgs = append(scpArgs, "-o", "UserKnownHostsFile="+pinnedHosts)
	}
	scpArgs = append(scpArgs, "--", saved[0], endpoint)
	scpCmd := exec.Command("scp", scpArgs...)
	if out, err := scpCmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("scp failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return fmt.Sprintf("SCP %s", endpoint), nil
}

// countFailedSystemdUnits returns the number of failed systemd units on the system.
func countFailedSystemdUnits() (int, []string) {
	out, err := exec.Command("systemctl", "--failed", "--no-legend", "--no-pager", "--plain").Output()
	if err != nil && len(out) == 0 {
		return 0, nil
	}
	var units []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) > 0 {
			units = append(units, fields[0])
		}
	}
	return len(units), units
}

// collectInstallerLogLines returns lines from /var/log/eluvixos-install.log combined with in-memory lines.
func collectInstallerLogLines(rawLines []string) []string {
	var lines []string
	if data, err := os.ReadFile("/var/log/eluvixos-install.log"); err == nil && len(data) > 0 {
		for _, l := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
			lines = append(lines, l)
		}
	}
	if len(lines) == 0 && len(rawLines) > 0 {
		lines = append(lines, rawLines...)
	}
	if len(lines) == 0 {
		lines = []string{
			"No installation has been executed yet in this session.",
			" Log path: /var/log/eluvixos-install.log",
			"",
			" Tip: Switch to Tab [2] to inspect captured background systemd service",
			"      & kernel warnings/errors, or Tab [3] for Hardware & Storage Probe.",
		}
	}
	return lines
}

// collectCapturedServiceAndSystemErrors returns failed systemd units and recent journalctl warning/error entries.
func collectCapturedServiceAndSystemErrors() []string {
	var lines []string
	lines = append(lines, "=== Captured Systemd Failed Units (Suppressed from Console TUI) ===")
	failedCnt, failedUnits := countFailedSystemdUnits()
	if failedCnt == 0 {
		lines = append(lines, "  [✓] No failed systemd units detected.")
	} else {
		lines = append(lines, fmt.Sprintf("  [!] %d failed unit(s) captured off-screen: %s", failedCnt, strings.Join(failedUnits, ", ")))
		if out, err := exec.Command("systemctl", "--failed", "--no-pager", "--plain").CombinedOutput(); err == nil && len(out) > 0 {
			for _, l := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
				lines = append(lines, "  "+l)
			}
		}
		for _, u := range failedUnits {
			lines = append(lines, "")
			lines = append(lines, fmt.Sprintf("--- Unit Status: %s ---", u))
			if uOut, err := exec.Command("systemctl", "status", u, "--no-pager", "-n", "12").CombinedOutput(); len(uOut) > 0 || err != nil {
				for _, l := range strings.Split(strings.TrimRight(string(uOut), "\n"), "\n") {
					lines = append(lines, "  "+l)
				}
			}
		}
	}

	lines = append(lines, "")
	lines = append(lines, "=== Recent System & Service Warnings / Errors (journalctl -p err..warning) ===")
	if jOut, err := exec.Command("journalctl", "-p", "err..warning", "-n", "80", "--no-pager", "-o", "short-iso").CombinedOutput(); err == nil && len(jOut) > 0 {
		for _, l := range strings.Split(strings.TrimRight(string(jOut), "\n"), "\n") {
			lines = append(lines, "  "+l)
		}
	} else if dOut, err := exec.Command("dmesg", "--level=err,warn").CombinedOutput(); err == nil && len(dOut) > 0 {
		for _, l := range strings.Split(strings.TrimRight(string(dOut), "\n"), "\n") {
			lines = append(lines, "  "+l)
		}
	} else {
		lines = append(lines, "  (No warning/error journal entries available)")
	}
	return lines
}

// collectHardwareAndStorageProbeLines returns hardware evaluation and block/ZFS/RAID diagnostics.
func collectHardwareAndStorageProbeLines(cfg InstallerConfig, eval HardwareEvaluation) []string {
	var lines []string
	lines = append(lines, "=== Hardware Self-Evaluation & Selected Installer Profile ===")
	lines = append(lines, fmt.Sprintf("  Appliance Edition : %s (%s)", strings.ToUpper(cfg.Edition), cfg.OSFamily))
	if cfg.Edition == "axonwall" {
		if normalized := normalizeStarterPacks(cfg.StarterPacks); len(normalized) > 0 {
			lines = append(lines, fmt.Sprintf("  Starter Packs     : %s", strings.Join(normalized, ", ")))
		} else {
			lines = append(lines, "  Starter Packs     : (none — Lean Router/NGFW Core only)")
		}
	}
	lines = append(lines, fmt.Sprintf("  Install Mode      : %s", strings.ToUpper(cfg.InstallMode)))
	lines = append(lines, fmt.Sprintf("  Firmware & RAM    : %s | %d MB RAM | TPM 2.0: %v", eval.FirmwareMode, eval.TotalRAMMB, eval.HasTPM2))
	lines = append(lines, fmt.Sprintf("  System OS Disks   : %s", eval.SystemDiskSummary))
	lines = append(lines, fmt.Sprintf("  OpenZFS Pool      : %s", eval.ZfsPoolSummary))
	lines = append(lines, fmt.Sprintf("  Slot Sizing       : %s", eval.SlotSizingNote))
	adminPassDiag := "(factory default)"
	if cfg.AdminPassword != "" {
		adminPassDiag = "[REDACTED]"
	}
	luksPassDiag := "(none)"
	if cfg.LuksPassphrase != "" {
		luksPassDiag = "[REDACTED]"
	}
	lines = append(lines, fmt.Sprintf("  Auth & LUKS2      : AdminUser=%s | AdminPass=%s | SSHKeys=%d (GitHub=%s) | LUKS2=%v (Passphrase=%s)", cfg.AdminUser, adminPassDiag, len(cfg.AdminSSHKeys), cfg.AdminGitHubUser, cfg.LuksEnabled, luksPassDiag))
	if cfg.LDAPEnabled {
		bindPassDiag := "(none)"
		if cfg.LDAPBindPassword != "" {
			bindPassDiag = "[REDACTED]"
		}
		lines = append(lines, fmt.Sprintf("  LDAP Provisioning : Mode=%s | Domain=%s | URI=%s | BaseDN=%s | Schema=%s | BindPass=%s", cfg.LDAPMode, cfg.LDAPDomain, cfg.LDAPURI, cfg.LDAPBaseDN, cfg.LDAPSchema, bindPassDiag))
	}
	if cfg.Edition == "k3s-storage" || cfg.K3sJoinToken != "" || cfg.K3sServerURL != "" {
		role := cfg.K3sRole
		if role == "" {
			role = "server"
		}
		tokDiag := "(none)"
		if cfg.K3sJoinToken != "" {
			tokDiag = "[REDACTED]"
		}
		effArc := cfg.ZfsArcMaxMB
		if effArc <= 0 {
			effArc = ComputeDefaultZfsArcMaxMB(eval.TotalRAMMB)
		}
		lines = append(lines, fmt.Sprintf("  K3s Storage Config: Role=%s | ServerURL=%s | JoinToken=%s | ZfsArcMaxMB=%d", role, cfg.K3sServerURL, tokDiag, effArc))
	}
	for _, note := range eval.EvaluationNotes {
		lines = append(lines, "  • "+note)
	}

	lines = append(lines, "")
	lines = append(lines, "=== Block Storage Devices (lsblk) ===")
	if out, err := exec.Command("lsblk", "-o", "NAME,SIZE,TYPE,FSTYPE,LABEL,MOUNTPOINT,MODEL").CombinedOutput(); err == nil && len(out) > 0 {
		for _, l := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
			lines = append(lines, "  "+l)
		}
	}

	lines = append(lines, "")
	lines = append(lines, "=== OpenZFS Pools (zpool status) ===")
	if out, err := exec.Command("zpool", "status").CombinedOutput(); err == nil && len(out) > 0 {
		for _, l := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
			lines = append(lines, "  "+l)
		}
	} else {
		lines = append(lines, "  (No active OpenZFS pools imported)")
	}

	lines = append(lines, "")
	lines = append(lines, "=== Linux Software RAID (mdadm /proc/mdstat) ===")
	if data, err := os.ReadFile("/proc/mdstat"); err == nil && len(data) > 0 {
		for _, l := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
			lines = append(lines, "  "+l)
		}
	} else {
		lines = append(lines, "  (No active mdadm arrays)")
	}
	return lines
}

// FormatInstallerDiagnosticsBundle builds a comprehensive plain-text diagnostic report for saving/exporting.
func FormatInstallerDiagnosticsBundle(cfg InstallerConfig, eval HardwareEvaluation, rawLines []string) string {
	var sb strings.Builder
	sb.WriteString("================================================================================\n")
	sb.WriteString(" ELUVIXOS NEXT-GEN INSTALLER — DIAGNOSTICS & LOG BUNDLE\n")
	sb.WriteString(fmt.Sprintf(" Generated: %s\n", time.Now().Format(time.RFC3339)))
	sb.WriteString("================================================================================\n\n")

	sb.WriteString("--- [1] HARDWARE & STORAGE PROBE ---\n")
	for _, l := range collectHardwareAndStorageProbeLines(cfg, eval) {
		sb.WriteString(l + "\n")
	}
	sb.WriteString("\n--- [2] CAPTURED SERVICE & SYSTEM ERRORS ---\n")
	for _, l := range collectCapturedServiceAndSystemErrors() {
		sb.WriteString(l + "\n")
	}
	sb.WriteString("\n--- [3] CLOUD-INIT & INTERCEPTED CONSOLE OUTPUT ---\n")
	for _, l := range collectCloudInitAndConsoleCaptureLines() {
		sb.WriteString(l + "\n")
	}
	sb.WriteString("\n--- [4] INSTALLER EXECUTION LOG ---\n")
	for _, l := range collectInstallerLogLines(rawLines) {
		sb.WriteString(l + "\n")
	}
	return redactDiagnosticsSecrets(sb.String(), cfg)
}

// SaveInstallerDiagnosticsBundle writes the diagnostics bundle to the requested path (and standard fallback paths).
func SaveInstallerDiagnosticsBundle(customPath string, cfg InstallerConfig, eval HardwareEvaluation, rawLines []string) ([]string, error) {
	bundle := FormatInstallerDiagnosticsBundle(cfg, eval, rawLines)
	targets := []string{
		"/var/log/eluvixos-installer-diagnostics.log",
		"/root/axonwall-installer-diagnostics.log",
	}
	if st, err := os.Stat("/mnt/slot_a/var/log"); err == nil && st.IsDir() {
		targets = append(targets, "/mnt/slot_a/var/log/eluvixos-installer-diagnostics.log")
	}
	customPath = strings.TrimSpace(customPath)
	if customPath != "" {
		if st, err := os.Stat(customPath); err == nil && st.IsDir() {
			customPath = filepath.Join(customPath, "axonwall-installer-diagnostics.log")
		}
		already := false
		for _, t := range targets {
			if t == customPath {
				already = true
				break
			}
		}
		if !already {
			targets = append([]string{customPath}, targets...)
		}
	}

	var saved []string
	var lastErr error
	for _, p := range targets {
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			lastErr = err
			continue
		}
		if err := os.WriteFile(p, []byte(bundle), 0600); err != nil {
			lastErr = err
			continue
		}
		saved = append(saved, p)
	}
	if len(saved) == 0 && lastErr != nil {
		return nil, lastErr
	}
	return saved, nil
}

// runInstallerLogsScreen renders the interactive Logs & Diagnostics TUI screen inside the installer.
func runInstallerLogsScreen(cfg InstallerConfig, eval HardwareEvaluation, rawLines []string, reader *bufio.Reader) {
	suppressConsoleNoise()
	activeTab := 1 // 1=Installer Log, 2=Service/System Errors, 3=Cloud-Init & Console Stream, 4=Hardware Probe
	if len(rawLines) == 0 {
		if _, err := os.Stat("/var/log/eluvixos-install.log"); err != nil {
			// Default to Captured Service & System Errors or Cloud-Init & Console Stream if install hasn't run yet
			if cnt, _ := countFailedSystemdUnits(); cnt > 0 {
				activeTab = 2
			} else if st, err := os.Stat("/var/log/eluvixos-console-capture.log"); err == nil && st.Size() > 0 {
				activeTab = 3
			} else if st, err := os.Stat("/var/log/cloud-init-output.log"); err == nil && st.Size() > 0 {
				activeTab = 3
			}
		}
	}
	scrollOffset := 0
	statusBanner := ""

	for {
		clearScreen()
		accent := colorEmerald
		if cfg.Edition == "vault" || cfg.Edition == "k3s-storage" {
			accent = colorBrightCya
		}
		fmt.Printf("%s%s╔══════════════════════════════════════════════════════════════════════════════╗%s\n", accent, colorBold, colorReset)
		fmt.Printf("%s%s║  📋  ELUVIXOS INSTALLER — LOGS, CAPTURED CONSOLE & DIAGNOSTICS PANE          ║%s\n", accent, colorBold, colorReset)
		fmt.Printf("%s%s║      Raw cloud-init, service & kernel output is intercepted & preserved here ║%s\n", colorCyan, colorBold, colorReset)
		fmt.Printf("%s%s╚══════════════════════════════════════════════════════════════════════════════╝%s\n", accent, colorBold, colorReset)

		failedCnt, _ := countFailedSystemdUnits()
		tab1Label := "[1] Install Log"
		tab2Label := fmt.Sprintf("[2] Service Errors (%d)", failedCnt)
		tab3Label := "[3] Cloud-Init & Console"
		tab4Label := "[4] Hardware Probe"

		renderTab := func(idx int, label string) string {
			if activeTab == idx {
				return accent + colorBold + "● " + label + colorReset
			}
			return colorDim + "  " + label + colorReset
		}
		fmt.Printf(" %s  %s  %s  %s\n", renderTab(1, tab1Label), renderTab(2, tab2Label), renderTab(3, tab3Label), renderTab(4, tab4Label))
		fmt.Println("────────────────────────────────────────────────────────────────────────────────")

		var lines []string
		switch activeTab {
		case 1:
			lines = collectInstallerLogLines(rawLines)
		case 2:
			lines = collectCapturedServiceAndSystemErrors()
		case 3:
			lines = collectCloudInitAndConsoleCaptureLines()
		case 4:
			lines = collectHardwareAndStorageProbeLines(cfg, eval)
		}

		pageSize := 13
		maxScroll := len(lines) - pageSize
		if maxScroll < 0 {
			maxScroll = 0
		}
		if scrollOffset > maxScroll {
			scrollOffset = maxScroll
		}
		if scrollOffset < 0 {
			scrollOffset = 0
		}

		endIdx := scrollOffset + pageSize
		if endIdx > len(lines) {
			endIdx = len(lines)
		}

		for i := scrollOffset; i < endIdx; i++ {
			line := lines[i]
			if runes := []rune(line); len(runes) > 78 {
				line = string(runes[:78])
			}
			lineColor := ""
			lower := strings.ToLower(line)
			switch {
			case strings.Contains(lower, "failed") || strings.Contains(lower, "[!]") || strings.Contains(lower, "error"):
				lineColor = colorRed
			case strings.Contains(lower, "warn"):
				lineColor = colorYellow
			case strings.HasPrefix(strings.TrimSpace(line), "===") || strings.HasPrefix(strings.TrimSpace(line), "---"):
				lineColor = colorCyan + colorBold
			case strings.Contains(line, "[✓]") || strings.Contains(line, "[+]"):
				lineColor = colorGreen
			}
			if lineColor != "" {
				fmt.Printf(" %s%s%s\n", lineColor, line, colorReset)
			} else {
				fmt.Printf(" %s\n", line)
			}
		}
		for i := endIdx - scrollOffset; i < pageSize; i++ {
			fmt.Println()
		}

		fmt.Println("────────────────────────────────────────────────────────────────────────────────")
		if statusBanner != "" {
			fmt.Printf(" %s\n", statusBanner)
		} else {
			fmt.Printf(" %sLines %d–%d of %d%s  (Console Interceptor: %sTIOCCONS ACTIVE%s)\n",
				colorDim, scrollOffset+1, endIdx, len(lines), colorReset, colorEmerald+colorBold, colorReset)
		}
		fmt.Printf(" %sControls:%s [1-4] Tab  [↑/↓/PgUp/PgDn] Scroll  %s[S] Save%s  %s[X] Ship Logs%s  [C] Clear  [B/Esc] Back\n",
			colorDim, colorReset, colorEmerald+colorBold, colorReset, colorCyan+colorBold, colorReset)

		key := readRawKey()
		statusBanner = ""
		switch key {
		case "1":
			activeTab = 1
			scrollOffset = 0
		case "2":
			activeTab = 2
			scrollOffset = 0
		case "3":
			activeTab = 3
			scrollOffset = 0
		case "4":
			activeTab = 4
			scrollOffset = 0
		case "LEFT":
			if activeTab > 1 {
				activeTab--
				scrollOffset = 0
			}
		case "RIGHT":
			if activeTab < 4 {
				activeTab++
				scrollOffset = 0
			}
		case "UP", "K":
			if scrollOffset > 0 {
				scrollOffset--
			}
		case "DOWN", "J":
			if scrollOffset < maxScroll {
				scrollOffset++
			}
		case "PGUP", "U":
			scrollOffset -= pageSize
			if scrollOffset < 0 {
				scrollOffset = 0
			}
		case "PGDN", "D", "SPACE":
			scrollOffset += pageSize
			if scrollOffset > maxScroll {
				scrollOffset = maxScroll
			}
		case "S":
			fmt.Print("\n Save path (Enter for /var/log & /root, or enter custom/USB path): ")
			customPath, _ := reader.ReadString('\n')
			savedPaths, err := SaveInstallerDiagnosticsBundle(customPath, cfg, eval, rawLines)
			if err != nil {
				statusBanner = fmt.Sprintf("%s[!] Failed to save diagnostics: %v%s", colorRed+colorBold, err, colorReset)
			} else {
				statusBanner = fmt.Sprintf("%s[✓] Saved diagnostics to: %s%s", colorEmerald+colorBold, strings.Join(savedPaths, ", "), colorReset)
			}
		case "X":
			fmt.Print("\n Ship logs to (https://url, syslog://host:514, or user@host:/path): ")
			dest, _ := reader.ReadString('\n')
			shippedTo, err := ShipInstallerDiagnosticsBundle(dest, cfg, eval, rawLines)
			if err != nil {
				statusBanner = fmt.Sprintf("%s[!] Log shipping failed: %v%s", colorRed+colorBold, err, colorReset)
			} else {
				statusBanner = fmt.Sprintf("%s[✓] Shipped diagnostics bundle via %s%s", colorEmerald+colorBold, shippedTo, colorReset)
			}
		case "C":
			_ = exec.Command("systemctl", "--no-ask-password", "reset-failed").Run()
			suppressConsoleNoise()
			statusBanner = fmt.Sprintf("%s[✓] Cleared failed systemd unit states and refreshed console capture.%s", colorEmerald+colorBold, colorReset)
		case "R", "REDRAW":
			suppressConsoleNoise()
			statusBanner = fmt.Sprintf("%s[✓] Refreshed logs and console capture.%s", colorCyan+colorBold, colorReset)
		case "B", "ESC", "Q", "BACKSPACE", "EOF":
			return
		}
	}
}

func renderInstallerBanner(cfg InstallerConfig, step int) {
	clearScreen()
	_, osName, kernel, _, _, memStr := getSystemInfo()
	fwMode := "Legacy BIOS"
	if hasUEFIFirmware() {
		fwMode = "UEFI"
	}
	tpmStr := colorDim + "Not Present" + colorReset
	if hasTPM2Device() {
		tpmStr = colorEmerald + colorBold + "TPM 2.0 Ready" + colorReset
	}

	title := "ELUVIXOS NEXT-GEN APPLIANCE INSTALLER"
	subtitle := "Enterprise Linux Next-Generation Firewall & SD-WAN Platform"
	accent := colorEmerald
	switch cfg.Edition {
	case "minimal":
		title = "ELUVIXOS MINIMAL EDITION INSTALLER"
		subtitle = "Hardened Minimal Appliance (Reduced Attack Surface — Plugins on Demand)"
		accent = colorEmerald
	case "vault":
		title = "ELUVIXOS VAULT EDITION INSTALLER"
		subtitle = "Hardened Immutable S3 Object-Lock Backup Appliance (SeaweedFS)"
		accent = colorBrightCya
	case "beaver":
		title = "ELUVIXOS BEAVER LOG SERVER INSTALLER"
		subtitle = "Centralized TLS Syslog Ingest + Loki + Immutable S3 Archive"
		accent = colorBrightCya
	case "k3s-storage":
		title = "K3S + ZFS STORAGE HOST INSTALLER"
		subtitle = "Barebones K3s + OpenZFS + OpenEBS ZFS-LocalPV Host (NGFW/UI bloat stripped)"
		accent = colorCyan
	case "edge-uki":
		title = "AXONWALL EDGE UKI A/B INSTALLER"
		subtitle = "Zero-Shell Stateless UEFI UKI Appliance (2-Part Compact or 3-Part Dual-ESP + Pairing)"
		accent = colorBrightCya
	}

	versionStr := "v0.11.41"
	if data, err := os.ReadFile("/etc/eluvixos/version"); err == nil {
		v := strings.TrimSpace(string(data))
		if v != "" {
			versionStr = "v" + strings.TrimPrefix(v, "v")
		}
	}

	fmt.Printf("%s%s╔══════════════════════════════════════════════════════════════════════════════╗%s\n", accent, colorBold, colorReset)
	fmt.Printf("%s%s║  🛡️  %-54s %15s  ║%s\n", accent, colorBold, title, versionStr, colorReset)
	fmt.Printf("%s%s║      %-70s  ║%s\n", colorCyan, colorBold, subtitle, colorReset)
	fmt.Printf("%s%s╚══════════════════════════════════════════════════════════════════════════════╝%s\n", accent, colorBold, colorReset)

	fmt.Printf(" %sOS:%s %-24s %sKernel:%s %-14s %sRAM:%s %s\n",
		colorDim, colorReset, osName,
		colorDim, colorReset, kernel,
		colorDim, colorReset, memStr)
	fmt.Printf(" %sBoot:%s %-22s %sSecurity:%s %-22s",
		colorDim, colorReset, fwMode,
		colorDim, colorReset, tpmStr)
	if ci := detectCloudInitSeed(); ci != "" {
		fmt.Printf(" %sCloud-Init:%s %sSeed Ready%s", colorDim, colorReset, colorGreen+colorBold, colorReset)
	}
	fmt.Println()

	fmt.Println("────────────────────────────────────────────────────────────────────────────────")
	if step == 0 {
		fmt.Printf(" %s%s[ ⚡ Express Hardware-Evaluated Setup ]%s  %s(Press [C] for Advanced Customization)%s\n",
			accent, colorBold, colorReset, colorDim, colorReset)
	} else {
		steps := []string{
			"1. Edition & Arch",
			"2. Disk Roles & RAID",
			"3. Storage & ZFS",
			"4. Security & Auth",
			"5. Review & Install",
		}
		fmt.Print(" ")
		for i, st := range steps {
			idx := i + 1
			if idx == step {
				fmt.Printf("%s%s[ %s ]%s", accent, colorBold, st, colorReset)
			} else if idx < step {
				fmt.Printf("%s✓ %s%s", colorGreen, st, colorReset)
			} else {
				fmt.Printf("%s  %s%s", colorDim, st, colorReset)
			}
			if i < len(steps)-1 {
				fmt.Printf(" %s──>%s ", colorDim, colorReset)
			}
		}
		fmt.Println()
	}
	fmt.Println("────────────────────────────────────────────────────────────────────────────────")
}

func renderTargetDiskWarningsLine(disks []DiskDevice, cfg InstallerConfig) string {
	hasNonEmpty, hasAxonwall, hasOtherOS, warnings := SummarizeTargetDiskWarnings(disks, cfg)
	if !hasNonEmpty || len(warnings) == 0 {
		return ""
	}
	joined := strings.Join(warnings, " | ")
	switch {
	case hasAxonwall:
		return fmt.Sprintf(" %s⚠️  EXISTING ELUVIXOS INSTALLATION DETECTED: %s%s\n", colorYellow+colorBold, joined, colorReset)
	case hasOtherOS:
		return fmt.Sprintf(" %s⚠️  EXISTING OPERATING SYSTEM DETECTED: %s%s\n", colorRed+colorBold, joined, colorReset)
	default:
		return fmt.Sprintf(" %s⚠️  NON-EMPTY TARGET DISK(S) DETECTED: %s%s\n", colorYellow+colorBold, joined, colorReset)
	}
}

func confirmReinstallFromInstalledSystem(reader *bufio.Reader, out io.Writer) bool {
	if out == nil {
		out = os.Stdout
	}
	hostname, _, _, _, _, _ := getSystemInfo()
	edition := detectInstalledEdition()
	mode := readInstalledMode()

	fmt.Fprintf(out, "%s%s╔══════════════════════════════════════════════════════════════════════════════╗%s\n", colorRed, colorBold, colorReset)
	fmt.Fprintf(out, "%s%s║  ⚠️   WARNING: SYSTEM IS BOOTED INTO AN ACTIVE ELUVIXOS INSTALLATION         ║%s\n", colorRed, colorBold, colorReset)
	fmt.Fprintf(out, "%s%s╚══════════════════════════════════════════════════════════════════════════════╝%s\n\n", colorRed, colorBold, colorReset)
	fmt.Fprintf(out, "  Host: %s%s%s | Edition: %s%s%s | Active Mode: %s%s%s\n\n",
		colorBold, hostname, colorReset,
		colorCyan+colorBold, edition, colorReset,
		colorYellow+colorBold, mode, colorReset)
	fmt.Fprintf(out, "  You are launching the Disk Installer Utility from a running, installed system.\n")
	fmt.Fprintf(out, "  Installing onto active or previously configured disks can overwrite live\n")
	fmt.Fprintf(out, "  partitions, keys, and ZFS pools. Only proceed for recovery or dedicated\n")
	fmt.Fprintf(out, "  secondary-disk imaging.\n\n")
	fmt.Fprintf(out, "  %sType 'yes' to enter the Disk Installer Utility (or press [Enter] to cancel): %s", colorYellow+colorBold, colorReset)

	line, err := reader.ReadString('\n')
	if err != nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(line), "yes")
}

func confirmTargetDiskOverwrite(disks []DiskDevice, cfg InstallerConfig, reader *bufio.Reader, out io.Writer) bool {
	if cfg.SelectivePartitions {
		// Dual-boot: 'yes' is not enough. The operator must type the exact
		// erase list; every other partition is preserved untouched.
		if out == nil {
			out = os.Stdout
		}
		plan := SelectivePlan{Targets: cfg.SelectiveTargets}
		fmt.Fprintf(out, "\n  %sSelective-partition install:%s only these partitions will be ERASED; the partition table and all other partitions (Windows, data) are preserved:\n", colorYellow+colorBold, colorReset)
		for _, t := range cfg.SelectiveTargets {
			fmt.Fprintf(out, "    - %s (%s)\n", t.Path, t.Role)
		}
		fmt.Fprintf(out, "  ESP: %s (%s mode; %s)\n", cfg.SelectiveESPPartition, cfg.SelectiveESPMode,
			map[bool]string{true: "never formatted", false: "formatted as AXON_EFI"}[cfg.SelectiveESPMode != string(SelectiveESPCreate)])
		fmt.Fprintf(out, "\n  %sType exactly '%s' to confirm (or press [Enter] to go back): %s", colorYellow+colorBold, SelectiveConfirmPhrase(plan), colorReset)
		line, err := reader.ReadString('\n')
		if err != nil {
			return false
		}
		if !SelectiveConfirmMatches(plan, line) {
			return false
		}
		return true
	}
	hasNonEmpty, hasAxonwall, hasOtherOS, _ := SummarizeTargetDiskWarnings(disks, cfg)
	if !hasNonEmpty {
		return true
	}
	if out == nil {
		out = os.Stdout
	}

	byPath := make(map[string]DiskDevice, len(disks))
	for _, d := range disks {
		byPath[d.Path] = d
	}
	var nonEmptyTargets []DiskDevice
	for _, p := range collectTargetDiskPaths(disks, cfg) {
		if d, ok := byPath[p]; ok && isDiskNonEmpty(d) {
			nonEmptyTargets = append(nonEmptyTargets, d)
		}
	}

	hdrColor := colorYellow
	hdrTitle := "⚠️   WARNING: TARGET STORAGE DISK(S) ARE NOT EMPTY"
	leadText := "Existing partitions, filesystems, or volume headers were detected on target storage:"
	switch {
	case hasAxonwall:
		hdrColor = colorYellow
		hdrTitle = "⚠️   EXISTING ELUVIXOS INSTALLATION DETECTED ON TARGET STORAGE"
		leadText = "We detected an existing EluvixOS installation on the target disk(s). Continuing will overwrite it:"
	case hasOtherOS:
		hdrColor = colorRed
		hdrTitle = "⚠️   EXISTING OPERATING SYSTEM DETECTED ON TARGET STORAGE"
		leadText = "An existing non-EluvixOS operating system was detected on the target disk(s). Continuing will erase it:"
	}

	fmt.Fprintf(out, "%s%s╔══════════════════════════════════════════════════════════════════════════════╗%s\n", hdrColor, colorBold, colorReset)
	fmt.Fprintf(out, "%s%s║  %-74s  ║%s\n", hdrColor, colorBold, hdrTitle, colorReset)
	fmt.Fprintf(out, "%s%s╚══════════════════════════════════════════════════════════════════════════════╝%s\n\n", hdrColor, colorBold, colorReset)
	fmt.Fprintf(out, "  %s\n\n", leadText)

	for _, d := range nonEmptyTargets {
		fmt.Fprintf(out, "   • %s%s%s (%.1f GB) — %s%s%s\n",
			colorBold, d.Path, colorReset, d.SizeGB, hdrColor+colorBold, d.ContentSummary, colorReset)
		limit := len(d.ContentDetails)
		if limit > 4 {
			limit = 4
		}
		for i := 0; i < limit; i++ {
			fmt.Fprintf(out, "       - %s\n", d.ContentDetails[i])
		}
		if len(d.ContentDetails) > 4 {
			fmt.Fprintf(out, "       - ... (%d more)\n", len(d.ContentDetails)-4)
		}
	}

	fmt.Fprintln(out)
	if cfg.KeepPartitions {
		fmt.Fprintf(out, "  %sMode:%s KeepPartitions=true (existing GPT table preserved; target filesystems formatted).\n", colorYellow+colorBold, colorReset)
	} else {
		fmt.Fprintf(out, "  %sAction:%s Target partition tables, bootloaders, and existing data will be PERMANENTLY ERASED.\n", colorRed+colorBold, colorReset)
	}
	fmt.Fprintf(out, "\n  %sType 'yes' to confirm overwriting target disk(s) (or press [Enter] to go back): %s", colorYellow+colorBold, colorReset)

	line, err := reader.ReadString('\n')
	if err != nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(line), "yes")
}

// printInstallerEditionSelector renders the 6-edition radio row for Step 0 and Step 1.
func printInstallerEditionSelector(edition string, withDescription bool) {
	ngfwBadge := colorDim + "( ) NGFW" + colorReset
	minimalBadge := colorDim + "( ) Minimal" + colorReset
	vaultBadge := colorDim + "( ) Vault" + colorReset
	beaverBadge := colorDim + "( ) Beaver" + colorReset
	k3sBadge := colorDim + "( ) K3s+ZFS" + colorReset
	ukiBadge := colorDim + "( ) Edge-UKI" + colorReset
	editionDesc := "Lean Router/NGFW Core (nftables, WireGuard, Kea DHCP, Unbound DNS) — opt-in plugins & starter packs"
	switch edition {
	case "minimal":
		minimalBadge = colorEmerald + colorBold + "(●) Minimal" + colorReset
		editionDesc = "Zero-role minimal attack surface: Core Web UI, Local RBAC & /bin/bash fallback — all roles on demand"
	case "vault":
		vaultBadge = colorBrightCya + colorBold + "(●) Vault" + colorReset
		editionDesc = "Immutable S3 Object-Lock Backup Appliance (SeaweedFS; firewall stack stripped)"
	case "beaver":
		beaverBadge = colorBrightCya + colorBold + "(●) Beaver" + colorReset
		editionDesc = "Log Server: TLS syslog ingest + Loki + immutable S3 archive (full EluvixOS, pack seeded)"
	case "k3s-storage":
		k3sBadge = colorCyan + colorBold + "(●) K3s+ZFS" + colorReset
		editionDesc = "Barebones K3s + OpenZFS + OpenEBS ZFS-LocalPV Host (NGFW/UI bloat stripped)"
	case "edge-uki":
		ukiBadge = colorBrightCya + colorBold + "(●) Edge-UKI" + colorReset
		editionDesc = "Zero-Shell Stateless Edge UKI (RAM-only /init, ESP A/B Slots + 6-Digit Cluster Pairing)"
	default:
		ngfwBadge = colorEmerald + colorBold + "(●) NGFW" + colorReset
	}
	fmt.Printf(" %s[E] Edition:%s %s  %s  %s  %s  %s  %s\n", colorBold, colorReset, ngfwBadge, minimalBadge, vaultBadge, beaverBadge, k3sBadge, ukiBadge)
	if withDescription {
		fmt.Printf("     %s%s%s\n", colorDim, editionDesc, colorReset)
	}
}

func formatStarterPacksSummary(packs []string) string {
	normalized := normalizeStarterPacks(packs)
	if len(normalized) == 0 {
		return "None (Lean Router/NGFW Core only — install packs later via Plugin Store)"
	}
	return strings.Join(normalized, ", ")
}

func runStarterPacksSelector(cfg *InstallerConfig) {
	if cfg == nil || cfg.Edition != "axonwall" {
		return
	}
	for {
		clearScreen()
		fmt.Printf("%s=== Optional Starter Packs (EluvixOS NGFW Edition) ===%s\n", colorBold+colorEmerald, colorReset)
		fmt.Printf("%sSeed curated plugin bundles on first boot. Base install remains Lean Router/NGFW Core.%s\n\n", colorDim, colorReset)

		active := make(map[string]bool)
		for _, id := range normalizeStarterPacks(cfg.StarterPacks) {
			active[id] = true
		}

		for i, pack := range canonicalInstallerStarterPacks {
			mark := "[ ]"
			col := colorDim
			if active[pack.ID] {
				mark = "[✓]"
				col = colorEmerald + colorBold
			}
			fmt.Printf("  [%d] %s%s %-20s%s — %s%s%s\n", i+1, col, mark, pack.ID, colorReset, colorBold, pack.Name, colorReset)
			fmt.Printf("      %s%s%s\n\n", colorDim, pack.Description, colorReset)
		}

		fmt.Printf("%sControls:%s [1-4] Toggle Pack  [C] Clear All  [Enter/Esc/Q] Done\n", colorDim, colorReset)
		switch readRawKey() {
		case "1":
			cfg.StarterPacks = toggleStarterPack(cfg.StarterPacks, canonicalInstallerStarterPacks[0].ID)
		case "2":
			cfg.StarterPacks = toggleStarterPack(cfg.StarterPacks, canonicalInstallerStarterPacks[1].ID)
		case "3":
			cfg.StarterPacks = toggleStarterPack(cfg.StarterPacks, canonicalInstallerStarterPacks[2].ID)
		case "4":
			cfg.StarterPacks = toggleStarterPack(cfg.StarterPacks, canonicalInstallerStarterPacks[3].ID)
		case "C":
			cfg.StarterPacks = nil
		case "ENTER", "ESC", "Q", "EOF":
			return
		}
	}
}

func formatSSHKeysTarget(cfg InstallerConfig) string {
	if cfg.LDAPEnabled {
		if strings.EqualFold(cfg.LDAPSchema, "freeipa") && cfg.LDAPMode == "external" {
			return "LDAP (ipaSshPubKey)"
		}
		return "LDAP (sshPublicKey)"
	}
	user := cfg.AdminUser
	if user == "" {
		user = "admin"
	}
	return fmt.Sprintf("~/.ssh/authorized_keys (%s)", user)
}

func formatFirstAdminSummary(cfg InstallerConfig) string {
	user := cfg.AdminUser
	if user == "" {
		user = "admin"
	}
	pwTag := "default"
	if cfg.AdminPassword != "" {
		pwTag = "custom"
	}
	keyTag := "no SSH keys"
	if len(cfg.AdminSSHKeys) > 0 {
		src := "manual"
		if cfg.AdminGitHubUser != "" {
			src = "@" + cfg.AdminGitHubUser
		}
		keyTag = fmt.Sprintf("%d key(s) from %s -> %s", len(cfg.AdminSSHKeys), src, formatSSHKeysTarget(cfg))
	} else if cfg.AdminGitHubUser != "" {
		keyTag = fmt.Sprintf("GitHub @%s (first-boot retry) -> %s", cfg.AdminGitHubUser, formatSSHKeysTarget(cfg))
	}
	modeTag := "Local POSIX"
	if cfg.LDAPEnabled {
		if cfg.LDAPMode == "external" {
			modeTag = fmt.Sprintf("External LDAP (%s)", cfg.LDAPSchema)
		} else {
			dom := cfg.LDAPDomain
			if dom == "" {
				dom = "axonwall.local"
			}
			modeTag = fmt.Sprintf("Embedded OpenLDAP (%s)", dom)
		}
	}
	return fmt.Sprintf("%s | %s | %s | %s", user, pwTag, modeTag, keyTag)
}

func promptAdminUsername(cfg *InstallerConfig, reader *bufio.Reader) {
	cur := cfg.AdminUser
	if cur == "" {
		cur = "admin"
	}
	fmt.Printf("\n Enter first administrator username [%s]: ", cur)
	line, _ := reader.ReadString('\n')
	line = strings.TrimSpace(line)
	if line == "" {
		cfg.AdminUser = cur
		return
	}
	clean, err := ValidateAdminUsername(line)
	if err != nil {
		fmt.Printf(" %s[!] %v%s\n", colorRed, err, colorReset)
		time.Sleep(1500 * time.Millisecond)
		return
	}
	cfg.AdminUser = clean
}

func promptAdminPassword(cfg *InstallerConfig, reader *bufio.Reader) {
	pw1, _ := readPassword(reader, "\n Enter new Administrator & Root password (min 8 chars, or empty for default): ")
	if pw1 == "" {
		cfg.AdminPassword = ""
		return
	}
	if len(pw1) < 8 {
		fmt.Printf(" %s[!] Password must be at least 8 characters.%s\n", colorRed, colorReset)
		time.Sleep(1200 * time.Millisecond)
		return
	}
	pw2, _ := readPassword(reader, " Confirm new Administrator & Root password: ")
	if pw1 == pw2 {
		cfg.AdminPassword = pw1
	} else {
		fmt.Printf(" %s[!] Passwords did not match.%s\n", colorRed, colorReset)
		time.Sleep(1200 * time.Millisecond)
	}
}

func runGitHubKeysPrompt(cfg *InstallerConfig, reader *bufio.Reader) {
	targetDesc := formatSSHKeysTarget(*cfg)
	fmt.Printf("\n%s%s── SSH Public Keys for '%s' (target: %s) ──%s\n", colorEmerald, colorBold, cfg.AdminUser, targetDesc, colorReset)
	fmt.Printf("   [1] Retrieve from GitHub (https://github.com/<username>.keys)\n")
	fmt.Printf("   [2] Paste OpenSSH public key manually\n")
	fmt.Printf("   [3] Clear configured SSH keys (%d loaded)\n", len(cfg.AdminSSHKeys))
	fmt.Printf(" Choice [1-3, Enter=1]: ")
	choiceLine, _ := reader.ReadString('\n')
	choice := strings.TrimSpace(choiceLine)
	if choice == "" {
		choice = "1"
	}
	switch choice {
	case "1":
		suggested := cfg.AdminGitHubUser
		if suggested == "" && cfg.AdminUser != "" && cfg.AdminUser != "admin" {
			suggested = cfg.AdminUser
		}
		if suggested != "" {
			fmt.Printf(" Enter GitHub username [%s]: ", suggested)
		} else {
			fmt.Print(" Enter GitHub username (empty to cancel): ")
		}
		ghLine, _ := reader.ReadString('\n')
		ghUser := strings.TrimSpace(ghLine)
		if ghUser == "" {
			ghUser = suggested
		}
		if ghUser == "" {
			return
		}
		cleanGH, err := ValidateGitHubUsername(ghUser)
		if err != nil {
			fmt.Printf(" %s[!] %v%s\n", colorRed, err, colorReset)
			time.Sleep(1500 * time.Millisecond)
			return
		}
		fmt.Printf(" %sFetching https://github.com/%s.keys ...%s\n", colorCyan, cleanGH, colorReset)
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		keys, skipped, fetchErr := FetchGitHubSSHKeys(ctx, nil, DefaultGitHubKeysBaseURL, cleanGH)
		if fetchErr != nil {
			if IsTransportOfflineError(fetchErr) {
				fmt.Printf(" %s[!] Network/GitHub unreachable (%v).%s\n", colorYellow, fetchErr, colorReset)
				fmt.Printf(" Queue '@%s' to fetch automatically on first boot into %s? (Y/n): ", cleanGH, targetDesc)
				ans, _ := reader.ReadString('\n')
				if a := strings.ToLower(strings.TrimSpace(ans)); a == "" || a == "y" || a == "yes" {
					cfg.AdminGitHubUser = cleanGH
					cfg.AdminSSHKeys = nil
					fmt.Printf(" %s[✓] Queued https://github.com/%s.keys for first-boot retrieval.%s\n", colorGreen, cleanGH, colorReset)
				}
			} else {
				fmt.Printf(" %s[!] %v%s\n", colorRed, fetchErr, colorReset)
			}
			pause(reader)
			return
		}
		if len(keys) == 0 {
			fmt.Printf(" %s[!] No supported SSH public keys found at https://github.com/%s.keys (skipped %d legacy).%s\n", colorYellow, cleanGH, skipped, colorReset)
			pause(reader)
			return
		}
		cfg.AdminGitHubUser = cleanGH
		cfg.AdminSSHKeys = make([]string, 0, len(keys))
		fmt.Printf(" %s[✓] Retrieved %d verified SSH public key(s) from @%s:%s\n", colorEmerald+colorBold, len(keys), cleanGH, colorReset)
		for i, k := range keys {
			cfg.AdminSSHKeys = append(cfg.AdminSSHKeys, k.Canonical)
			fmt.Printf("     %d. %-24s %s\n", i+1, k.Algorithm, k.Fingerprint)
		}
		if skipped > 0 {
			fmt.Printf("     %s(Skipped %d legacy ssh-dss key(s))%s\n", colorDim, skipped, colorReset)
		}
		fmt.Printf("     Destination: %s%s%s\n", colorCyan, targetDesc, colorReset)
		pause(reader)
	case "2":
		fmt.Print(" Paste OpenSSH public key line (ed25519/ecdsa/rsa>=2048): ")
		line, _ := reader.ReadString('\n')
		keys, _, err := ParseAndValidateSSHPublicKeys(line, cfg.AdminUser)
		if err != nil {
			fmt.Printf(" %s[!] %v%s\n", colorRed, err, colorReset)
			pause(reader)
			return
		}
		if len(keys) == 0 {
			return
		}
		cfg.AdminSSHKeys = append(cfg.AdminSSHKeys, keys[0].Canonical)
		fmt.Printf(" %s[✓] Added %s (%s) -> %s%s\n", colorEmerald, keys[0].Algorithm, keys[0].Fingerprint, targetDesc, colorReset)
		pause(reader)
	case "3":
		cfg.AdminGitHubUser = ""
		cfg.AdminSSHKeys = nil
		fmt.Printf(" %s[✓] Cleared configured SSH public keys.%s\n", colorYellow, colorReset)
		time.Sleep(1000 * time.Millisecond)
	}
}

func runLDAPProvisionWizard(cfg *InstallerConfig, reader *bufio.Reader) {
	if cfg.Edition == "edge-uki" {
		fmt.Printf("\n %s[!] LDAP provisioning is not supported on edge-uki edition.%s\n", colorYellow, colorReset)
		time.Sleep(1400 * time.Millisecond)
		return
	}
	embeddedAllowed := cfg.Edition != "vault" && cfg.Edition != "k3s-storage"
	for {
		clearScreen()
		fmt.Printf("%s%s╔══════════════════════════════════════════════════════════════════════════════╗%s\n", colorEmerald, colorBold, colorReset)
		fmt.Printf("%s%s║  IDENTITY & LDAP PROVISIONING                                                ║%s\n", colorEmerald, colorBold, colorReset)
		fmt.Printf("%s%s╚══════════════════════════════════════════════════════════════════════════════╝%s\n\n", colorEmerald, colorBold, colorReset)
		modeLabel := "Local POSIX account (SSH keys -> ~/.ssh/authorized_keys)"
		if cfg.LDAPEnabled && cfg.LDAPMode == "embedded" {
			modeLabel = "Embedded OpenLDAP + SSSD (SSH keys -> straight into LDAP)"
		} else if cfg.LDAPEnabled && cfg.LDAPMode == "external" {
			modeLabel = fmt.Sprintf("External LDAP / FreeIPA (%s, SSH keys -> straight into LDAP)", cfg.LDAPSchema)
		}
		fmt.Printf(" Active Mode: %s%s%s\n\n", colorCyan+colorBold, modeLabel, colorReset)
		fmt.Printf("   [1] Local POSIX Account (no LDAP; keys -> ~/.ssh/authorized_keys)\n")
		if embeddedAllowed {
			fmt.Printf("   [2] Embedded OpenLDAP + SSSD (auto-bootstrapped; keys -> LDAP sshPublicKey)\n")
		} else {
			fmt.Printf("   %s[2] Embedded OpenLDAP + SSSD (unavailable on %s edition)%s\n", colorDim, cfg.Edition, colorReset)
		}
		fmt.Printf("   [3] External OpenLDAP / FreeIPA (keys -> LDAP sshPublicKey / ipaSshPubKey)\n")
		if cfg.LDAPEnabled && cfg.LDAPMode == "embedded" {
			dom := cfg.LDAPDomain
			if dom == "" {
				dom = "axonwall.local"
			}
			fmt.Printf("\n   [4] LDAP Domain : %s%s%s (Base DN: %s)\n", colorEmerald, dom, colorReset, DeriveLDAPBaseDNFromDomain(dom))
		} else if cfg.LDAPEnabled && cfg.LDAPMode == "external" {
			bindPassTag := "(none)"
			if cfg.LDAPBindPassword != "" {
				bindPassTag = "[REDACTED]"
			}
			fmt.Printf("\n   [4] URI      : %s%s%s\n", colorCyan, cfg.LDAPURI, colorReset)
			fmt.Printf("   [5] Base DN  : %s%s%s\n", colorCyan, cfg.LDAPBaseDN, colorReset)
			fmt.Printf("   [6] Schema   : %s%s%s (toggle rfc2307 / freeipa)\n", colorCyan, cfg.LDAPSchema, colorReset)
			fmt.Printf("   [7] Bind DN  : %s%s%s  (Pass: %s)\n", colorCyan, cfg.LDAPBindDN, colorReset, bindPassTag)
			fmt.Printf("   [8] CA Cert  : %s%s%s\n", colorCyan, cfg.LDAPCACertPath, colorReset)
		}
		fmt.Println("\n────────────────────────────────────────────────────────────────────────────────")
		fmt.Printf(" %sControls:%s Select option number, or [Enter / Q] Done\n", colorDim, colorReset)
		key := readRawKey()
		switch key {
		case "1":
			cfg.LDAPEnabled = false
		case "2":
			if embeddedAllowed {
				cfg.LDAPEnabled = true
				cfg.LDAPMode = "embedded"
				cfg.LDAPSchema = "rfc2307"
				if cfg.LDAPDomain == "" {
					cfg.LDAPDomain = "axonwall.local"
				}
			}
		case "3":
			cfg.LDAPEnabled = true
			cfg.LDAPMode = "external"
			if cfg.LDAPSchema == "" {
				cfg.LDAPSchema = "rfc2307"
			}
			if cfg.LDAPURI == "" {
				fmt.Print("\n Enter External LDAP URI (e.g. ldaps://ipa.corp.example:636): ")
				line, _ := reader.ReadString('\n')
				cfg.LDAPURI = strings.TrimSpace(line)
			}
			if cfg.LDAPBaseDN == "" {
				fmt.Print(" Enter LDAP Base DN (e.g. dc=corp,dc=example): ")
				line, _ := reader.ReadString('\n')
				cfg.LDAPBaseDN = strings.TrimSpace(line)
			}
			if err := ValidateExternalLDAPConfig(cfg.LDAPURI, cfg.LDAPBaseDN, cfg.LDAPSchema, cfg.LDAPBindDN); err != nil {
				fmt.Printf(" %s[!] %v%s\n", colorRed, err, colorReset)
				pause(reader)
			}
		case "4":
			if cfg.LDAPEnabled && cfg.LDAPMode == "embedded" {
				fmt.Printf("\n Enter Embedded OpenLDAP domain [%s]: ", cfg.LDAPDomain)
				line, _ := reader.ReadString('\n')
				if strings.TrimSpace(line) != "" {
					if d, err := ValidateLDAPDomain(line); err != nil {
						fmt.Printf(" %s[!] %v%s\n", colorRed, err, colorReset)
						pause(reader)
					} else {
						cfg.LDAPDomain = d
					}
				}
			} else if cfg.LDAPEnabled && cfg.LDAPMode == "external" {
				fmt.Printf("\n Enter External LDAP URI [%s]: ", cfg.LDAPURI)
				line, _ := reader.ReadString('\n')
				if strings.TrimSpace(line) != "" {
					cfg.LDAPURI = strings.TrimSpace(line)
				}
			}
		case "5":
			if cfg.LDAPEnabled && cfg.LDAPMode == "external" {
				fmt.Printf("\n Enter LDAP Base DN [%s]: ", cfg.LDAPBaseDN)
				line, _ := reader.ReadString('\n')
				if strings.TrimSpace(line) != "" {
					cfg.LDAPBaseDN = strings.TrimSpace(line)
				}
			}
		case "6":
			if cfg.LDAPEnabled && cfg.LDAPMode == "external" {
				if cfg.LDAPSchema == "freeipa" {
					cfg.LDAPSchema = "rfc2307"
				} else {
					cfg.LDAPSchema = "freeipa"
				}
			}
		case "7":
			if cfg.LDAPEnabled && cfg.LDAPMode == "external" {
				fmt.Printf("\n Enter LDAP Bind DN [%s]: ", cfg.LDAPBindDN)
				line, _ := reader.ReadString('\n')
				cfg.LDAPBindDN = strings.TrimSpace(line)
				if cfg.LDAPBindDN != "" {
					pw, _ := readPassword(reader, " Enter LDAP Bind Password (masked, empty to keep/clear): ")
					cfg.LDAPBindPassword = pw
				} else {
					cfg.LDAPBindPassword = ""
				}
			}
		case "8":
			if cfg.LDAPEnabled && cfg.LDAPMode == "external" {
				fmt.Printf("\n Enter CA Certificate Path (empty for system roots) [%s]: ", cfg.LDAPCACertPath)
				line, _ := reader.ReadString('\n')
				cfg.LDAPCACertPath = strings.TrimSpace(line)
			}
		case "ENTER", "Q", "ESC", "EOF":
			return
		}
	}
}

func runFirstAdminWizard(cfg *InstallerConfig, reader *bufio.Reader) {
	for {
		clearScreen()
		fmt.Printf("%s%s╔══════════════════════════════════════════════════════════════════════════════╗%s\n", colorEmerald, colorBold, colorReset)
		fmt.Printf("%s%s║  FIRST ADMIN USER, GITHUB SSH KEYS & LDAP PROVISIONING                       ║%s\n", colorEmerald, colorBold, colorReset)
		fmt.Printf("%s%s╚══════════════════════════════════════════════════════════════════════════════╝%s\n\n", colorEmerald, colorBold, colorReset)
		pwDisp := colorYellow + "Default / Generated on install" + colorReset
		if cfg.AdminPassword != "" {
			pwDisp = colorEmerald + colorBold + "Custom Password Set (scrypt + SSHA)" + colorReset
		}
		keyDisp := colorDim + "None (press [3] to fetch from GitHub or paste)" + colorReset
		if len(cfg.AdminSSHKeys) > 0 {
			keyDisp = fmt.Sprintf("%s%d key(s) -> %s%s", colorEmerald+colorBold, len(cfg.AdminSSHKeys), formatSSHKeysTarget(*cfg), colorReset)
		} else if cfg.AdminGitHubUser != "" {
			keyDisp = fmt.Sprintf("%sGitHub @%s queued for first boot -> %s%s", colorYellow, cfg.AdminGitHubUser, formatSSHKeysTarget(*cfg), colorReset)
		}
		ldapDisp := colorCyan + "Disabled (Local POSIX user + ~/.ssh/authorized_keys)" + colorReset
		if cfg.LDAPEnabled {
			if cfg.LDAPMode == "external" {
				ldapDisp = fmt.Sprintf("%sExternal %s (%s)%s", colorEmerald+colorBold, cfg.LDAPSchema, cfg.LDAPURI, colorReset)
			} else {
				dom := cfg.LDAPDomain
				if dom == "" {
					dom = "axonwall.local"
				}
				ldapDisp = fmt.Sprintf("%sEmbedded OpenLDAP + SSSD (domain=%s)%s", colorEmerald+colorBold, dom, colorReset)
			}
		}
		fmt.Printf("   [1] First Admin Username : %s%s%s\n", colorCyan+colorBold, cfg.AdminUser, colorReset)
		fmt.Printf("   [2] Admin & Root Pass    : %s\n", pwDisp)
		fmt.Printf("   [3] GitHub / SSH Keys    : %s\n", keyDisp)
		fmt.Printf("   [4] LDAP Provisioning    : %s\n", ldapDisp)
		fmt.Println("\n────────────────────────────────────────────────────────────────────────────────")
		fmt.Printf(" %sControls:%s [1-4] Configure   [Enter / Q] Done\n", colorDim, colorReset)
		switch readRawKey() {
		case "1":
			promptAdminUsername(cfg, reader)
		case "2":
			promptAdminPassword(cfg, reader)
		case "3":
			runGitHubKeysPrompt(cfg, reader)
		case "4":
			runLDAPProvisionWizard(cfg, reader)
		case "ENTER", "Q", "ESC", "EOF":
			return
		}
	}
}

// RunNextGenInstallerTUI launches the interactive multi-step EluvixOS Next-Gen Installer TUI.
func RunNextGenInstallerTUI(reader *bufio.Reader) {
	suppressConsoleNoise()
	installerPath := "/usr/local/bin/axonwall-install"
	if _, err := os.Stat(installerPath); err != nil {
		clearScreen()
		fmt.Printf("%s[!] Installer utility '%s' not found on this system.%s\n", colorRed, installerPath, colorReset)
		pause(reader)
		return
	}

	reinstallConfirmed := false
	if !isLiveMode() {
		clearScreen()
		if !confirmReinstallFromInstalledSystem(reader, os.Stdout) {
			return
		}
		reinstallConfirmed = true
	}

	cfg := DefaultInstallerConfig()
	disks, eval := EvaluateHardwareProfile(DiscoverDisksForEdition(cfg.Edition), &cfg)

	step := 0
	archCursor := 0
	diskCursor := 0
	zfsCursor := 0
	secCursor := 0

	for step >= 0 && step <= 5 {
		suppressConsoleNoise()
		switch step {
		case 0:
			renderInstallerBanner(cfg, 0)
			primaryMB := syncDiskRolesAndConfig(disks, &cfg)
			normalizeSlotMBForMode(&cfg, recommendedSlotGBForDiskMB(primaryMB), primaryMB)
			eval = RefreshHardwareEval(disks, &cfg)
			layout := ComputePartitionLayout(primaryMB, cfg)

			printInstallerEditionSelector(cfg.Edition, true)
			fmt.Println()

			fmt.Printf(" %sSelect Installation Architecture (Hardware-Evaluated):%s\n", colorBold, colorReset)
			type archOpt struct {
				mode  string
				title string
				desc  string
			}
			var archOptions []archOpt
			if cfg.Edition == "edge-uki" {
				archOptions = []archOpt{
					{
						mode:  "uki-compact",
						title: "Compact Single-ESP A/B + Seed (2 Partitions)",
						desc:  "ESP (slot-A.efi + slot-B.efi + rollback.efi) + cidata — mirrored across all selected disks (>= 512 MB)",
					},
					{
						mode:  "uki-dual-esp",
						title: "Hardware Dual-ESP A/B + Seed (3 Partitions)",
						desc:  "Dedicated AXON_ESP_A + AXON_ESP_B FAT32 partitions + cidata with dual UEFI boot entries (>= 1 GB)",
					},
				}
				if archCursor >= len(archOptions) {
					archCursor = 0
				}
			} else {
				archOptions = []archOpt{
					{
						mode:  "ab",
						title: "Dual-Root A/B Architecture (Recommended)",
						desc:  "Unbrickable dual OS slots (Slot A + Slot B) with watchdog rollback & persistent data",
					},
					{
						mode:  "zbm",
						title: "ZFSBootMenu Root-on-ZFS (All-in-ZFS zroot)",
						desc:  "Copy-on-write ZFS Boot Environments, atomic snapshots & pure ZFSBootMenu boot",
					},
					{
						mode:  "btrfs",
						title: "Btrfs + Snapper Root (CoW Subvolumes & Snapshots)",
						desc:  "Btrfs subvolumes (@, @snapshots, @var_log), Snapper pre/post snapshots & GRUB bootable rollback",
					},
					{
						mode:  "rolling",
						title: "Rolling Standard Linux (Single-Root)",
						desc:  "Single mutable root partition (axon_root) for compact VMs or standard APT workflow",
					},
				}
			}
			for i, opt := range archOptions {
				selected := cfg.InstallMode == opt.mode
				cursor := "  "
				if i == archCursor {
					cursor = colorEmerald + colorBold + "➜ " + colorReset
				}
				radio := "( )"
				if selected {
					radio = colorEmerald + colorBold + "(●)" + colorReset
				}
				fmt.Printf(" %s%s %s[%d] %s%s\n", cursor, radio, colorBold, i+1, opt.title, colorReset)
				fmt.Printf("        %s%s%s\n", colorDim, opt.desc, colorReset)
			}

			pwSummary := colorYellow + "Factory Default (admin / axonwall — prompted on first web login)" + colorReset
			if cfg.AdminPassword != "" {
				pwSummary = colorEmerald + colorBold + "Custom Password Set (scrypt)" + colorReset
			}
			luksSummary := colorDim + "Disabled (Press [L] to enable LUKS2 AES-XTS-512)" + colorReset
			if cfg.LuksEnabled {
				if cfg.LuksTPM2 && eval.HasTPM2 {
					luksSummary = colorEmerald + colorBold + "Enabled (LUKS2 + Hardware TPM 2.0 Auto-Unlock)" + colorReset
				} else {
					luksSummary = colorEmerald + colorBold + "Enabled (LUKS2 Passphrase)" + colorReset
				}
			}

			fmt.Println("────────────────────────────────────────────────────────────────────────────────")
			fmt.Printf(" %sHardware Self-Evaluation & Recommended Profile:%s\n", colorBold, colorReset)
			if len(disks) == 0 {
				fmt.Printf("   %s[!] No unmounted target storage disks (>= 2 GB) detected. Press [R] to rescan.%s\n", colorRed+colorBold, colorReset)
			} else {
				fmt.Printf("   • %-22s : %s%s%s\n", "Target System Disk(s)", colorEmerald+colorBold, eval.SystemDiskSummary, colorReset)
				fmt.Printf("   • %-22s : %s%s%s\n", "OpenZFS Storage Pool", colorGreen+colorBold, eval.ZfsPoolSummary, colorReset)
				if cfg.KeepPartitions {
					fmt.Printf("   • %-22s : %sKeep Existing Pre-Partitioned Disk Layout [X]%s\n", "Partition Table [X]", colorYellow+colorBold, colorReset)
				} else {
					fmt.Printf("   • %-22s : %s%s%s\n", "Boot & Root Layout", colorCyan+colorBold, eval.SlotSizingNote, colorReset)
				}
				fmt.Printf("   • %-22s : %s%s%s\n", "Network Setup [Q->2/3]", colorCyan, formatPreInstallNetworkSummary(), colorReset)
				if cfg.Edition == "k3s-storage" {
					effArc := cfg.ZfsArcMaxMB
					if effArc <= 0 {
						effArc = ComputeDefaultZfsArcMaxMB(eval.TotalRAMMB)
					}
					roleDesc := "Standalone SQLite Server + OpenEBS ZFS-LocalPV"
					if cfg.K3sRole == "agent" {
						roleDesc = "Cluster Storage Worker Agent"
						if cfg.K3sServerURL != "" {
							roleDesc += " (" + cfg.K3sServerURL + ")"
						}
					}
					fmt.Printf("   • %-22s : %s%s | ARC Cap: %d MiB%s\n", "K3s Role & ARC [G]", colorCyan+colorBold, roleDesc, effArc, colorReset)
					if cfg.K3sPairSummary != "" {
						fmt.Printf("   • %-22s : %s%s%s\n", "Cluster Pairing [B]", colorEmerald+colorBold, cfg.K3sPairSummary, colorReset)
					}
				} else if cfg.Edition == "edge-uki" {
					srcSummary := "Network Download (" + cfg.UkiSku + ")"
					if cfg.UkiSourceMode == "local" {
						srcSummary = "Attached Device / Local (" + cfg.UkiSourcePath + ")"
					} else if cfg.UkiDownloadURL != "" {
						srcSummary = "Network URL (" + cfg.UkiDownloadURL + ")"
					}
					fmt.Printf("   • %-22s : %s%s%s\n", "UKI Image Source [U/S]", colorCyan+colorBold, srcSummary, colorReset)
					pairDisp := colorYellow + "Standalone / Unpaired (Press [B] for 6-Digit Cluster Pairing)" + colorReset
					if cfg.UkiPairSummary != "" {
						pairDisp = colorEmerald + colorBold + cfg.UkiPairSummary + colorReset
					}
					fmt.Printf("   • %-22s : %s\n", "Cluster Pairing  [B]", pairDisp)
				}
				fmt.Printf("   • %-22s : %s\n", "Data Encryption [L]", luksSummary)
				if cfg.Edition != "edge-uki" {
					fmt.Printf("   • %-22s : %s%s%s\n", "First Admin     [A]", colorCyan+colorBold, formatFirstAdminSummary(cfg), colorReset)
				}
				fmt.Printf("   • %-22s : %s\n\n", "Admin Password  [P]", pwSummary)
				fmt.Println(RenderPartitionBar(layout, cfg, 64))
			}

			var allTargetDisks []string
			allTargetDisks = append(allTargetDisks, cfg.SystemDisks...)
			allTargetDisks = append(allTargetDisks, cfg.ZfsExtraDisks...)
			allTargetDisks = append(allTargetDisks, cfg.ZfsSlogDisks...)
			allTargetDisks = append(allTargetDisks, cfg.ZfsL2arcDisks...)
			allTargetDisks = append(allTargetDisks, cfg.ZfsSpareDisks...)
			fmt.Println("────────────────────────────────────────────────────────────────────────────────")
			if wLine := renderTargetDiskWarningsLine(disks, cfg); wLine != "" {
				fmt.Print(wLine)
			}
			var layoutFitErr error
			if !cfg.KeepPartitions {
				layoutFitErr = ValidatePartitionLayoutFit(primaryMB, cfg)
				if layoutFitErr != nil {
					fmt.Printf(" %s[!] %v%s\n", colorRed+colorBold, layoutFitErr, colorReset)
				}
			}
			if len(allTargetDisks) > 0 {
				if cfg.KeepPartitions {
					fmt.Printf(" %sReady to install onto pre-partitioned [%s] (preserving existing partition table).%s\n",
						colorYellow, strings.Join(allTargetDisks, ", "), colorReset)
				} else {
					fmt.Printf(" %sReady to install onto [%s] (existing data on target disk(s) will be erased).%s\n",
						colorYellow, strings.Join(allTargetDisks, ", "), colorReset)
				}
			}
			if cfg.Edition == "k3s-storage" {
				fmt.Printf(" %sControls:%s %s[Enter / I] Express Install%s  [E] Ed  [B] Pair w/ 6-Digit Code  [G] K3s Role  [A] Admin/Keys/LDAP  [P] Pass  [L] LUKS2  [C] Custom  %s[V] Logs%s  [Q] CLI\n",
					colorDim, colorReset, colorEmerald+colorBold, colorReset, colorCyan+colorBold, colorReset)
			} else if cfg.Edition == "edge-uki" {
				fmt.Printf(" %sControls:%s %s[Enter / I] Install UKI%s  [E] Ed  [B] Pair w/ 6-Digit Code  [U] UKI Source  [S] SKU  [1-2/↑/↓] Layout  [C] Custom  %s[V] Logs%s  [Q] CLI\n",
					colorDim, colorReset, colorEmerald+colorBold, colorReset, colorCyan+colorBold, colorReset)
			} else {
				fmt.Printf(" %sControls:%s %s[Enter / I] Express Install%s  [E] Ed  [1-4/↑/↓] Arch  [A] Admin/Keys/LDAP  [P] Pass  [L] LUKS2  [X] KeepParts  [C] Custom  %s[V] Logs%s  [Q] CLI\n",
					colorDim, colorReset, colorEmerald+colorBold, colorReset, colorCyan+colorBold, colorReset)
			}

			key := readRawKey()
			switch key {
			case "UP":
				if archCursor > 0 {
					archCursor--
					cfg.InstallMode = archOptions[archCursor].mode
					normalizeSlotMBForMode(&cfg, recommendedSlotGBForDiskMB(primaryMB), primaryMB)
				}
			case "DOWN", "J":
				if archCursor < len(archOptions)-1 {
					archCursor++
					cfg.InstallMode = archOptions[archCursor].mode
					normalizeSlotMBForMode(&cfg, recommendedSlotGBForDiskMB(primaryMB), primaryMB)
				}
			case "1", "2", "3", "4":
				idx, _ := strconv.Atoi(key)
				if idx-1 >= 0 && idx-1 < len(archOptions) {
					archCursor = idx - 1
					cfg.InstallMode = archOptions[archCursor].mode
					normalizeSlotMBForMode(&cfg, recommendedSlotGBForDiskMB(primaryMB), primaryMB)
				}
			case "SPACE":
				cfg.InstallMode = archOptions[archCursor].mode
				normalizeSlotMBForMode(&cfg, recommendedSlotGBForDiskMB(primaryMB), primaryMB)
			case "E":
				prevEd := cfg.Edition
				cycleEdition(&cfg)
				if prevEd == "edge-uki" || cfg.Edition == "edge-uki" {
					disks, eval = EvaluateHardwareProfile(DiscoverDisksForEdition(cfg.Edition), &cfg)
					archCursor = 0
				} else {
					eval = RefreshHardwareEval(disks, &cfg)
				}
			case "B":
				if cfg.Edition == "k3s-storage" {
					runK3sPairWizard(&cfg, eval, reader)
				} else if cfg.Edition == "edge-uki" {
					runFleetUkiPairWizard(&cfg, reader)
				}
			case "U":
				if cfg.Edition == "edge-uki" {
					runUkiSourceWizard(&cfg, reader)
				}
			case "S":
				if cfg.Edition == "edge-uki" {
					cycleUkiSku(&cfg)
				}
			case "G":
				if cfg.Edition == "k3s-storage" {
					if cfg.K3sRole == "agent" {
						cfg.K3sRole = "server"
					} else {
						cfg.K3sRole = "agent"
						if cfg.K3sServerURL == "" {
							fmt.Print("\n Enter K3s Control-Plane URL (e.g. https://10.0.0.1:6443): ")
							urlLine, _ := reader.ReadString('\n')
							urlLine = strings.TrimSpace(urlLine)
							if urlLine != "" && !strings.ContainsAny(urlLine, " \t\n\r\"'") {
								cfg.K3sServerURL = urlLine
							}
							if tok, err := readPassword(reader, " Enter K3s Cluster Join Token (masked): "); err == nil && tok != "" {
								cfg.K3sJoinToken = tok
							}
						}
					}
				}
			case "K":
				if archCursor > 0 {
					archCursor--
					cfg.InstallMode = archOptions[archCursor].mode
					normalizeSlotMBForMode(&cfg, recommendedSlotGBForDiskMB(primaryMB), primaryMB)
				}
			case "X":
				cfg.KeepPartitions = !cfg.KeepPartitions
			case "A":
				if cfg.Edition != "edge-uki" {
					runFirstAdminWizard(&cfg, reader)
				}
			case "P":
				promptAdminPassword(&cfg, reader)
			case "L":
				cfg.LuksEnabled = !cfg.LuksEnabled
				if cfg.LuksEnabled && cfg.LuksPassphrase == "" {
					pw1, _ := readPassword(reader, "\n Enter LUKS2 encryption passphrase: ")
					if pw1 != "" {
						pw2, _ := readPassword(reader, " Confirm LUKS2 encryption passphrase: ")
						if pw1 == pw2 {
							cfg.LuksPassphrase = pw1
						} else {
							fmt.Printf(" %s[!] Passphrases did not match. Disabling LUKS2.%s\n", colorRed, colorReset)
							cfg.LuksEnabled = false
							time.Sleep(1200 * time.Millisecond)
						}
					} else {
						cfg.LuksEnabled = false
					}
				}
			case "R":
				disks, eval = EvaluateHardwareProfile(DiscoverDisksForEdition(cfg.Edition), &cfg)
			case "V":
				runInstallerLogsScreen(cfg, eval, nil, reader)
			case "C":
				step = 1
			case "I", "ENTER":
				primaryMB := syncDiskRolesAndConfig(disks, &cfg)
				if !cfg.KeepPartitions {
					if fitErr := ValidatePartitionLayoutFit(primaryMB, cfg); fitErr != nil {
						fmt.Printf("\n %s[!] %v%s\n", colorRed+colorBold, fitErr, colorReset)
						pause(reader)
						continue
					}
				}
				if len(cfg.SystemDisks) > 0 {
					clearScreen()
					if !confirmTargetDiskOverwrite(disks, cfg, reader, os.Stdout) {
						continue
					}
					executeLiveInstallation(cfg, eval, installerPath, reader, reinstallConfirmed, true)
					return
				}
			case "Q", "ESC", "EOF":
				return
			}

		case 1:
			renderInstallerBanner(cfg, 1)
			primaryMB := syncDiskRolesAndConfig(disks, &cfg)
			normalizeSlotMBForMode(&cfg, recommendedSlotGBForDiskMB(primaryMB), primaryMB)
			printInstallerEditionSelector(cfg.Edition, true)
			fmt.Println("────────────────────────────────────────────────────────────────────────────────")
			fmt.Printf(" %sSelect Appliance Storage & Boot Architecture:%s\n\n", colorBold, colorReset)

			type archOpt struct {
				mode  string
				title string
				desc  string
			}
			var archOptions []archOpt
			if cfg.Edition == "edge-uki" {
				archOptions = []archOpt{
					{
						mode:  "uki-compact",
						title: "Compact Single-ESP A/B + Seed (2 Partitions)",
						desc:  "ESP (slot-A.efi + slot-B.efi + rollback.efi) + cidata — mirrored across all selected disks (>= 512 MB)",
					},
					{
						mode:  "uki-dual-esp",
						title: "Hardware Dual-ESP A/B + Seed (3 Partitions)",
						desc:  "Dedicated AXON_ESP_A + AXON_ESP_B FAT32 partitions + cidata with dual UEFI boot entries (>= 1 GB)",
					},
				}
				if archCursor >= len(archOptions) {
					archCursor = 0
				}
			} else {
				archOptions = []archOpt{
					{
						mode:  "ab",
						title: "Dual-Root A/B Architecture (Recommended)",
						desc:  "Unbrickable dual OS slots (Slot A + Slot B) with hardware watchdog rollback & persistent /var/lib/eluvixos",
					},
					{
						mode:  "zbm",
						title: "ZFSBootMenu Root-on-ZFS (All-in-ZFS zroot)",
						desc:  "Copy-on-write ZFS Boot Environments, atomic pre-upgrade snapshots & 100% OpenZFS root pool boot",
					},
					{
						mode:  "btrfs",
						title: "Btrfs + Snapper Root (CoW Subvolumes & Snapshots)",
						desc:  "Btrfs subvolumes (@, @snapshots, @var_log), Snapper pre/post snapshots & GRUB bootable rollback",
					},
					{
						mode:  "rolling",
						title: "Rolling Standard Linux (Single-Root)",
						desc:  "Single root partition (axon_root) for compact virtual machines or cloud hypervisors",
					},
				}
			}

			for i, opt := range archOptions {
				selected := cfg.InstallMode == opt.mode
				cursor := "  "
				if i == archCursor {
					cursor = colorEmerald + colorBold + "➜ " + colorReset
				}
				radio := "( )"
				if selected {
					radio = colorEmerald + colorBold + "(●)" + colorReset
				}
				fmt.Printf(" %s%s %s[%d] %s%s\n", cursor, radio, colorBold, i+1, opt.title, colorReset)
				fmt.Printf("        %s%s%s\n\n", colorDim, opt.desc, colorReset)
			}

			slotGB := cfg.SlotMB / 1024
			fmt.Println("────────────────────────────────────────────────────────────────────────────────")
			if cfg.InstallMode == "zbm" {
				fmt.Printf(" %sFilesystem Architecture:%s %s100%% OpenZFS (zroot Boot Environments + Datasets, lz4)%s\n",
					colorBold, colorReset, colorEmerald+colorBold, colorReset)
			} else if cfg.InstallMode == "btrfs" {
				fmt.Printf(" %sFilesystem Architecture:%s %s100%% Btrfs + Snapper (@, @snapshots, @var_log, zstd:1 + GRUB Rollback)%s\n",
					colorBold, colorReset, colorCyan+colorBold, colorReset)
			} else {
				fmt.Printf(" %s[S] Root Slot Size:%s %s%d GB%s    %s[F] Root/Data Filesystem:%s %s%s%s\n",
					colorBold, colorReset, colorCyan+colorBold, slotGB, colorReset,
					colorBold, colorReset, colorCyan+colorBold, strings.ToUpper(cfg.RootFSType), colorReset)
			}
			if cfg.Edition == "axonwall" {
				fmt.Printf(" %s[P] Starter Packs:%s %s%s%s\n",
					colorBold, colorReset, colorEmerald, formatStarterPacksSummary(cfg.StarterPacks), colorReset)
			}
			fmt.Println("────────────────────────────────────────────────────────────────────────────────")
			packControl := ""
			if cfg.Edition == "axonwall" {
				packControl = "  [P] Packs"
			}
			if cfg.InstallMode == "zbm" || cfg.InstallMode == "btrfs" {
				fmt.Printf(" %sControls:%s [E] Edition%s  [↑/↓] Move  [Space/1-4] Arch  [V] Logs  [B] Express  [Enter] Next  [Q] Cancel\n", colorDim, colorReset, packControl)
			} else {
				fmt.Printf(" %sControls:%s [E] Edition%s  [↑/↓] Move  [Space/1-4] Arch  [S] Slot Size  [F] ext4/xfs  [V] Logs  [B] Express  [Enter] Next\n", colorDim, colorReset, packControl)
			}

			key := readRawKey()
			switch key {
			case "V":
				runInstallerLogsScreen(cfg, eval, nil, reader)
			case "E":
				prevEd := cfg.Edition
				cycleEdition(&cfg)
				if prevEd == "edge-uki" || cfg.Edition == "edge-uki" {
					disks, eval = EvaluateHardwareProfile(DiscoverDisksForEdition(cfg.Edition), &cfg)
					archCursor = 0
				} else {
					eval = RefreshHardwareEval(disks, &cfg)
				}
			case "P":
				if cfg.Edition == "axonwall" {
					runStarterPacksSelector(&cfg)
				}
			case "UP", "K":
				if archCursor > 0 {
					archCursor--
					if cfg.InstallMode != archOptions[archCursor].mode {
						cfg.InstallMode = archOptions[archCursor].mode
						cfg.CustomPartitions = nil
					}
					normalizeSlotMBForMode(&cfg, recommendedSlotGBForDiskMB(primaryMB), primaryMB)
				}
			case "DOWN", "J":
				if archCursor < len(archOptions)-1 {
					archCursor++
					if cfg.InstallMode != archOptions[archCursor].mode {
						cfg.InstallMode = archOptions[archCursor].mode
						cfg.CustomPartitions = nil
					}
					normalizeSlotMBForMode(&cfg, recommendedSlotGBForDiskMB(primaryMB), primaryMB)
				}
			case "1", "2", "3", "4":
				idx, _ := strconv.Atoi(key)
				if idx-1 >= 0 && idx-1 < len(archOptions) {
					archCursor = idx - 1
					if cfg.InstallMode != archOptions[archCursor].mode {
						cfg.InstallMode = archOptions[archCursor].mode
						cfg.CustomPartitions = nil
					}
					normalizeSlotMBForMode(&cfg, recommendedSlotGBForDiskMB(primaryMB), primaryMB)
				}
			case "SPACE":
				if cfg.InstallMode != archOptions[archCursor].mode {
					cfg.InstallMode = archOptions[archCursor].mode
					cfg.CustomPartitions = nil
				}
				normalizeSlotMBForMode(&cfg, recommendedSlotGBForDiskMB(primaryMB), primaryMB)
			case "S":
				if cfg.InstallMode == "rolling" {
					if cfg.Edition == "k3s-storage" && primaryMB < 32768 {
						switch cfg.SlotMB {
						case 4096:
							cfg.SlotMB = 8192
						case 8192:
							cfg.SlotMB = 16384
						default:
							cfg.SlotMB = 4096
						}
					} else if cfg.SlotMB == 8192 {
						cfg.SlotMB = 16384
					} else {
						cfg.SlotMB = 8192
					}
				} else if cfg.InstallMode != "zbm" && cfg.InstallMode != "btrfs" {
					switch cfg.SlotMB {
					case 2048:
						cfg.SlotMB = 4096
					case 4096:
						cfg.SlotMB = 8192
					case 8192:
						cfg.SlotMB = 16384
					default:
						cfg.SlotMB = 2048
					}
				}
			case "F":
				if cfg.InstallMode != "zbm" && cfg.InstallMode != "btrfs" {
					if cfg.RootFSType == "ext4" {
						cfg.RootFSType = "xfs"
						cfg.DataFSType = "xfs"
					} else {
						cfg.RootFSType = "ext4"
						cfg.DataFSType = "ext4"
					}
				}
			case "B", "BACKSPACE", "LEFT":
				step = 0
			case "ENTER", "RIGHT":
				cfg.InstallMode = archOptions[archCursor].mode
				normalizeSlotMBForMode(&cfg, recommendedSlotGBForDiskMB(primaryMB), primaryMB)
				step = 2
			case "Q", "ESC", "EOF":
				return
			}

		case 2:
			renderInstallerBanner(cfg, 2)
			primaryMB := syncDiskRolesAndConfig(disks, &cfg)

			fmt.Printf(" %sAssign Storage Disk Roles (System Boot, Dedicated ZFS Pool, SLOG & L2ARC):%s\n", colorBold, colorReset)
			fmt.Printf(" %sExample: Assign 2x 32GB disks as [OS SYSTEM] RAID-1, 2x 1TB disks as [ZFS DATA], plus optional [ZFS SLOG] & [ZFS L2ARC].%s\n\n", colorDim, colorReset)

			if len(disks) == 0 {
				fmt.Printf(" %s[!] No unmounted target storage disks (>= 2 GB) detected.%s\n", colorRed+colorBold, colorReset)
				fmt.Printf("     Press [R] to rescan block devices, [W] for Shell Wizard, or [B] to go back.\n")
			} else {
				for i, d := range disks {
					cursor := "  "
					if i == diskCursor {
						cursor = colorEmerald + colorBold + "➜ " + colorReset
					}
					badge := formatDiskRoleBadge(d)
					contentBadge := formatDiskContentBadge(d)
					remTag := ""
					if d.Removable {
						remTag = colorYellow + " [Removable]" + colorReset
					}
					fmt.Printf(" %s%s  %s%-12s%s  %8.1f GB  %-8s  %s%s  %s\n",
						cursor, badge, colorBold, d.Path, colorReset, d.SizeGB, d.Transport, d.Model, remTag, contentBadge)
				}
			}

			raidSummary := colorYellow + "None selected (assign at least 1 disk as [OS SYSTEM])" + colorReset
			if len(cfg.SystemDisks) == 1 {
				if cfg.InstallMode == "zbm" {
					raidSummary = fmt.Sprintf("%sSingle-Disk ZFS Root Pool zroot (%s)%s", colorCyan+colorBold, cfg.SystemDisks[0], colorReset)
				} else if cfg.InstallMode == "btrfs" {
					raidSummary = fmt.Sprintf("%sSingle-Disk Btrfs + Snapper Root (%s)%s", colorCyan+colorBold, cfg.SystemDisks[0], colorReset)
				} else {
					raidSummary = fmt.Sprintf("%sSingle System Disk (%s)%s", colorCyan+colorBold, cfg.SystemDisks[0], colorReset)
				}
			} else if len(cfg.SystemDisks) >= 2 {
				if cfg.InstallMode == "zbm" {
					raidSummary = fmt.Sprintf("%sMirrored ZFS Root Pool zroot across %d disks (%s)%s", colorEmerald+colorBold, len(cfg.SystemDisks), strings.Join(cfg.SystemDisks, ", "), colorReset)
				} else if cfg.InstallMode == "btrfs" {
					raidSummary = fmt.Sprintf("%sBtrfs RAID-1 Mirror across %d disks (%s)%s", colorEmerald+colorBold, len(cfg.SystemDisks), strings.Join(cfg.SystemDisks, ", "), colorReset)
				} else {
					raidSummary = fmt.Sprintf("%smdadm RAID-1 System Mirror across %d disks (%s)%s", colorEmerald+colorBold, len(cfg.SystemDisks), strings.Join(cfg.SystemDisks, ", "), colorReset)
				}
			}

			zfsDataSummary := colorDim + "No dedicated data disks (uses System Disk ZFS partition if enabled)" + colorReset
			if len(cfg.ZfsExtraDisks) > 0 {
				zfsDataSummary = fmt.Sprintf("%s%d Dedicated Data VDEV(s) for pool 'tank' (%s)%s",
					colorGreen+colorBold, len(cfg.ZfsExtraDisks), strings.Join(cfg.ZfsExtraDisks, ", "), colorReset)
			}

			slogStr := "None"
			if len(cfg.ZfsSlogDisks) == 1 {
				slogStr = cfg.ZfsSlogDisks[0]
			} else if len(cfg.ZfsSlogDisks) >= 2 {
				slogStr = "Mirror(" + strings.Join(cfg.ZfsSlogDisks, ",") + ")"
			}
			l2arcStr := "None"
			if len(cfg.ZfsL2arcDisks) > 0 {
				l2arcStr = strings.Join(cfg.ZfsL2arcDisks, ",")
			}
			spareStr := "None"
			if len(cfg.ZfsSpareDisks) > 0 {
				spareStr = strings.Join(cfg.ZfsSpareDisks, ",")
			}

			fmt.Println("\n────────────────────────────────────────────────────────────────────────────────")
			fmt.Printf(" %sSystem Boot OS :%s %s\n", colorBold, colorReset, raidSummary)
			fmt.Printf(" %sZFS Data Pool  :%s %s\n", colorBold, colorReset, zfsDataSummary)
			fmt.Printf(" %sZFS Accel/Spare:%s %sSLOG (ZIL):%s %-16s %sL2ARC (Cache):%s %-16s %sSpare:%s %s\n",
				colorBold, colorReset,
				colorYellow+colorBold, colorReset, slogStr,
				colorBrightCya+colorBold, colorReset, l2arcStr,
				colorMagenta+colorBold, colorReset, spareStr)
			if len(cfg.SystemDisks) > 0 {
				layout := ComputePartitionLayout(primaryMB, cfg)
				fmt.Println(RenderPartitionBar(layout, cfg, 64))
			}
			fmt.Println("────────────────────────────────────────────────────────────────────────────────")
			fmt.Printf(" %sRole Keys:%s [Space] Cycle Role  [S] System OS  [D] ZFS Data  [G] ZFS SLOG  [C] ZFS L2ARC  [H] Hot Spare  [U] Unused\n", colorDim, colorReset)
			fmt.Printf(" %sNavigation:%s [↑/↓] Move  [A] Auto-Tier  [X] Keep Existing Partitions (%v)  [Y] Selective Dual-Boot (%v)  [R] Rescan  [V] Logs  [B] Back  [Enter] Next\n", colorDim, colorReset, cfg.KeepPartitions, cfg.SelectivePartitions)
			if cfg.SelectivePartitions {
				fmt.Printf(" %sSelective dual-boot:%s erase only %v; ESP %s reused; all other partitions preserved.\n", colorYellow+colorBold, colorReset, SelectiveErasePaths(SelectivePlan{Targets: cfg.SelectiveTargets}), cfg.SelectiveESPPartition)
			}

			key := readRawKey()
			switch key {
			case "V":
				runInstallerLogsScreen(cfg, eval, nil, reader)
			case "X":
				cfg.KeepPartitions = !cfg.KeepPartitions
			case "Y":
				if cfg.SelectivePartitions {
					cfg.SelectivePartitions = false
					cfg.SelectiveTargets = nil
					cfg.SelectiveESPPartition = ""
				} else if len(disks) > 0 && diskCursor < len(disks) {
					plan, problems := DiscoverSelectivePlan(disks[diskCursor].Path, cfg.InstallMode)
					if len(problems) > 0 {
						fmt.Printf("\n %sSelective dual-boot not available on %s:%s\n", colorRed+colorBold, disks[diskCursor].Path, colorReset)
						for _, problem := range problems {
							fmt.Printf("   - %s\n", problem)
						}
						fmt.Printf(" Pre-create and label axon_root_a/axon_root_b/axon_data (and optionally axon_zfs_1) partitions, keep an ESP on the disk, then press [Y] again. Press any key.\n")
						_ = readRawKey()
					} else {
						cfg.SelectivePartitions = true
						cfg.KeepPartitions = true
						cfg.SelectiveESPMode = string(SelectiveESPReuse)
						cfg.SelectiveESPPartition = plan.ESPPartition
						cfg.SelectiveTargets = plan.Targets
						for i := range disks {
							if disks[i].Path == plan.Disk {
								setDiskRole(&disks[i], "system")
							} else {
								setDiskRole(&disks[i], "none")
							}
						}
						cfg.customDiskRoles = true
					}
				}
			case "UP", "K":
				if diskCursor > 0 {
					diskCursor--
				}
			case "DOWN", "J":
				if diskCursor < len(disks)-1 {
					diskCursor++
				}
			case "SPACE":
				if len(disks) > 0 && diskCursor < len(disks) {
					cycleDiskRole(&disks[diskCursor])
					cfg.customDiskRoles = true
				}
			case "S":
				if len(disks) > 0 && diskCursor < len(disks) {
					if disks[diskCursor].Role == "system" {
						setDiskRole(&disks[diskCursor], "none")
					} else {
						setDiskRole(&disks[diskCursor], "system")
					}
					cfg.customDiskRoles = true
				}
			case "D":
				if len(disks) > 0 && diskCursor < len(disks) {
					if disks[diskCursor].Role == "zfs-data" {
						setDiskRole(&disks[diskCursor], "none")
					} else {
						setDiskRole(&disks[diskCursor], "zfs-data")
					}
					cfg.customDiskRoles = true
				}
			case "G":
				if len(disks) > 0 && diskCursor < len(disks) {
					if disks[diskCursor].Role == "zfs-slog" {
						setDiskRole(&disks[diskCursor], "none")
					} else {
						setDiskRole(&disks[diskCursor], "zfs-slog")
					}
					cfg.customDiskRoles = true
				}
			case "C":
				if len(disks) > 0 && diskCursor < len(disks) {
					if disks[diskCursor].Role == "zfs-l2arc" {
						setDiskRole(&disks[diskCursor], "none")
					} else {
						setDiskRole(&disks[diskCursor], "zfs-l2arc")
					}
					cfg.customDiskRoles = true
				}
			case "H":
				if len(disks) > 0 && diskCursor < len(disks) {
					if disks[diskCursor].Role == "zfs-spare" {
						setDiskRole(&disks[diskCursor], "none")
					} else {
						setDiskRole(&disks[diskCursor], "zfs-spare")
					}
					cfg.customDiskRoles = true
				}
			case "U":
				if len(disks) > 0 && diskCursor < len(disks) {
					setDiskRole(&disks[diskCursor], "none")
					cfg.customDiskRoles = true
				}
			case "A":
				cfg.customDiskRoles = false
				disks = AutoAssignDiskRoles(disks)
				// If all disks are homogeneous and user pressed [A], mirror first 2 as system and rest as zfs-data
				sysCount := 0
				dataCount := 0
				for _, d := range disks {
					if d.Role == "system" {
						sysCount++
					} else if d.Role == "zfs-data" {
						dataCount++
					}
				}
				if sysCount == 1 && dataCount == 0 && len(disks) >= 2 {
					setDiskRole(&disks[0], "system")
					setDiskRole(&disks[1], "system")
					for i := 2; i < len(disks); i++ {
						setDiskRole(&disks[i], "zfs-data")
					}
				}
			case "1", "2", "3", "4", "5", "6", "7", "8", "9":
				idx, _ := strconv.Atoi(key)
				if idx >= 1 && idx <= len(disks) {
					diskCursor = idx - 1
					cycleDiskRole(&disks[diskCursor])
					cfg.customDiskRoles = true
				}
			case "R":
				cfg.customDiskRoles = false
				disks = AutoAssignDiskRoles(DiscoverDisks())
				diskCursor = 0
			case "W":
				clearScreen()
				cmd := exec.Command("/bin/sh", installerPath, "--shell-wizard")
				cmd.Env = append(os.Environ(), "AXONWALL_REINSTALL_CONFIRMED=1")
				cmd.Stdin = os.Stdin
				cmd.Stdout = os.Stdout
				cmd.Stderr = os.Stderr
				_ = cmd.Run()
				pause(reader)
				return
			case "B", "BACKSPACE", "LEFT":
				step = 1
			case "ENTER", "RIGHT":
				syncDiskRolesAndConfig(disks, &cfg)
				if len(cfg.SystemDisks) > 0 {
					// If dedicated ZFS Data disks are assigned in A/B or Rolling mode, default System Disk to 100% OS & System Data
					if len(cfg.ZfsExtraDisks) > 0 && cfg.InstallMode != "zbm" && cfg.InstallMode != "btrfs" {
						cfg.ZfsAllocMode = "none"
						zfsCursor = 3
					}
					step = 3
				}
			case "Q", "ESC", "EOF":
				return
			}

		case 3:
			renderInstallerBanner(cfg, 3)
			primaryMB := syncDiskRolesAndConfig(disks, &cfg)
			layout := ComputePartitionLayout(primaryMB, cfg)

			logsStatus := colorDim + "Disabled (Unified on Root)" + colorReset
			if cfg.LogsEnabled {
				logsStatus = fmt.Sprintf("%sEnabled (%d GB %s axon_logs)%s", colorYellow+colorBold, cfg.LogsGB, strings.ToUpper(cfg.LogsFSType), colorReset)
			}

			slogDesc := colorDim + "None (Internal Pool ZIL)" + colorReset
			if len(cfg.ZfsSlogDisks) == 1 {
				slogDesc = fmt.Sprintf("%sDedicated SLOG Device (%s)%s", colorYellow+colorBold, cfg.ZfsSlogDisks[0], colorReset)
			} else if len(cfg.ZfsSlogDisks) >= 2 {
				slogDesc = fmt.Sprintf("%sMirrored SLOG VDEV (%s)%s", colorYellow+colorBold, strings.Join(cfg.ZfsSlogDisks, ", "), colorReset)
			}

			l2arcDesc := colorDim + "None (RAM ARC Only)" + colorReset
			if len(cfg.ZfsL2arcDisks) > 0 {
				l2arcDesc = fmt.Sprintf("%sDedicated L2ARC Cache (%s)%s", colorBrightCya+colorBold, strings.Join(cfg.ZfsL2arcDisks, ", "), colorReset)
			}

			spareDesc := colorDim + "None" + colorReset
			if len(cfg.ZfsSpareDisks) > 0 {
				spareDesc = fmt.Sprintf("%sHot Spare (%s)%s", colorMagenta+colorBold, strings.Join(cfg.ZfsSpareDisks, ", "), colorReset)
			}

			if cfg.InstallMode == "zbm" {
				fmt.Printf(" %sZFSBootMenu Root-on-ZFS Storage & Partitioning Architecture:%s\n\n", colorBold, colorReset)
				fmt.Println(RenderPartitionBar(layout, cfg, 64))
				fmt.Println()

				zrootTopo := "Single-Disk VDEV"
				if len(cfg.SystemDisks) >= 2 {
					zrootTopo = fmt.Sprintf("RAID-1 Mirror (%d System Disks)", len(cfg.SystemDisks))
				}
				if len(cfg.CustomPartitions) > 0 {
					fmt.Printf(" %s%s[●] Custom Partition Table Active:%s %d partition(s) edited in Partition Editor\n",
						colorYellow, colorBold, colorReset, len(cfg.CustomPartitions))
				} else if layout.TankMB > 0 {
					fmt.Printf(" %s%s[●] Split Large-Disk Layout:%s 512M EFI + %s Swap + %s ZFS zroot (%s) + %s Remainder\n",
						colorEmerald, colorBold, colorReset, formatMiBShort(layout.SwapMB), formatMiBShort(layout.ZfsMB), zrootTopo, formatMiBShort(layout.TankMB))
					fmt.Printf("     %sRemainder Target:%s %s\n", colorDim, colorReset, tailPoolModeDisplay(cfg.TailMode))
				} else {
					fmt.Printf(" %s%s[●] System Root Pool (zroot):%s %s on [%s] (%s)\n",
						colorEmerald, colorBold, colorReset, formatMiBShort(layout.ZfsMB), strings.Join(cfg.SystemDisks, ", "), zrootTopo)
				}
				fmt.Printf("     %sDatasets: zroot/ROOT/axonwall (Boot Environment) + zroot/data/axonwall (lz4)%s\n\n", colorDim, colorReset)

				if len(cfg.ZfsExtraDisks) > 0 {
					fmt.Printf(" %s%s[●] Dedicated Extra Disks (tank):%s %d Whole-Disk Data VDEV(s) [%s] mounted at /mnt/tank\n",
						colorGreen, colorBold, colorReset, len(cfg.ZfsExtraDisks), strings.Join(cfg.ZfsExtraDisks, ", "))
				}

				rootDisp := "Auto (64 GB on >=128G disk)"
				if cfg.RootGB > 0 {
					rootDisp = fmt.Sprintf("%d GB", cfg.RootGB)
				}
				swapDisp := "Auto (4–16 GB on >=128G disk)"
				if cfg.SwapGB < 0 {
					swapDisp = "Disabled"
				} else if cfg.SwapGB > 0 {
					swapDisp = fmt.Sprintf("%d GB", cfg.SwapGB)
				}
				fmt.Println("────────────────────────────────────────────────────────────────────────────────")
				fmt.Printf(" %s[S] ZFS System (zroot) Size :%s %s%s%s\n", colorBold, colorReset, colorEmerald+colorBold, rootDisp, colorReset)
				fmt.Printf(" %s[W] Swap Partition Size     :%s %s%s%s\n", colorBold, colorReset, colorYellow+colorBold, swapDisp, colorReset)
				fmt.Printf(" %s[M] Remainder / Tank Type   :%s %s%s%s\n", colorBold, colorReset, colorGreen+colorBold, tailPoolModeDisplay(cfg.TailMode), colorReset)
				fmt.Printf(" %s[T] OpenZFS Pool Topology   :%s %s%s%s\n", colorBold, colorReset, colorCyan+colorBold, strings.ToUpper(cfg.ZfsTopology), colorReset)
				fmt.Printf(" %s[L] Dedicated /var/log Set  :%s %s\n", colorBold, colorReset, logsStatus)
				fmt.Printf(" %s    SLOG / L2ARC / Spare    :%s %s | %s | %s\n", colorBold, colorReset, slogDesc, l2arcDesc, spareDesc)
				fmt.Println("────────────────────────────────────────────────────────────────────────────────")
				fmt.Printf(" %sControls:%s [P] Partition Editor  [S] Root GB  [W] Swap GB  [M] Remainder Type  [T] Topology  [L] /var/log  [D] Disks  [B] Back  [Enter] Next\n", colorDim, colorReset)

				key := readRawKey()
				switch key {
				case "V":
					runInstallerLogsScreen(cfg, eval, nil, reader)
				case "P":
					runPartitionEditorScreen(&cfg, primaryMB, reader)
				case "S":
					cfg.CustomPartitions = nil
					fmt.Printf("\n Enter ZFS system (zroot) size in GB (0 = auto 64G) [%d]: ", cfg.RootGB)
					line, _ := reader.ReadString('\n')
					if v, err := strconv.Atoi(strings.TrimSpace(line)); err == nil && v >= 0 {
						cfg.RootGB = v
					}
				case "W":
					cfg.CustomPartitions = nil
					fmt.Printf("\n Enter Swap size in GB (0 = auto, -1 = disable) [%d]: ", cfg.SwapGB)
					line, _ := reader.ReadString('\n')
					if v, err := strconv.Atoi(strings.TrimSpace(line)); err == nil && v >= -1 {
						cfg.SwapGB = v
					}
				case "M":
					cfg.CustomPartitions = nil
					cfg.TailMode = cycleTailPoolMode(cfg.TailMode)
				case "L":
					cfg.LogsEnabled = !cfg.LogsEnabled
				case "T":
					topos := []string{"auto", "mirror", "raidz1", "raidz2", "raidz3", "stripe"}
					for i, t := range topos {
						if cfg.ZfsTopology == t {
							cfg.ZfsTopology = topos[(i+1)%len(topos)]
							break
						}
					}
				case "D", "B", "BACKSPACE", "LEFT":
					step = 2
				case "ENTER", "RIGHT":
					step = 4
				case "Q", "ESC", "EOF":
					return
				}
			} else if cfg.InstallMode == "btrfs" {
				fmt.Printf(" %sBtrfs + Snapper Storage & Partitioning Architecture:%s\n\n", colorBold, colorReset)
				fmt.Println(RenderPartitionBar(layout, cfg, 64))
				fmt.Println()

				btrfsTopo := "Single-Disk Btrfs (DUP metadata, zstd:1)"
				if len(cfg.SystemDisks) >= 2 {
					btrfsTopo = fmt.Sprintf("Native Btrfs RAID-1 Mirror (%d System Disks, -d raid1 -m raid1)", len(cfg.SystemDisks))
				}
				if len(cfg.CustomPartitions) > 0 {
					fmt.Printf(" %s%s[●] Custom Partition Table Active:%s %d partition(s) edited in Partition Editor\n",
						colorYellow, colorBold, colorReset, len(cfg.CustomPartitions))
				} else if layout.TankMB > 0 {
					fmt.Printf(" %s%s[●] Split Large-Disk Layout:%s 512M EFI + %s Swap + %s Btrfs Root (%s) + %s Remainder\n",
						colorCyan, colorBold, colorReset, formatMiBShort(layout.SwapMB), formatMiBShort(layout.BtrfsMB), btrfsTopo, formatMiBShort(layout.TankMB))
					fmt.Printf("     %sRemainder Target:%s %s\n", colorDim, colorReset, tailPoolModeDisplay(cfg.TailMode))
				} else {
					fmt.Printf(" %s%s[●] Btrfs Root Volume (LABEL=axon_btrfs):%s %.1f GB on [%s] (%s)\n",
						colorCyan, colorBold, colorReset, float64(layout.BtrfsMB)/1024.0, strings.Join(cfg.SystemDisks, ", "), btrfsTopo)
				}
				if cfg.LuksEnabled {
					fmt.Printf("     %sSubvolumes: @ (/), @snapshots (/.snapshots), @var_log (/var/log) | /var/lib/eluvixos on LUKS2 axon_data%s\n\n", colorDim, colorReset)
				} else {
					fmt.Printf("     %sSubvolumes: @ (/), @snapshots (/.snapshots), @var_log (/var/log), @var_lib_axonwall (/var/lib/eluvixos)%s\n\n", colorDim, colorReset)
				}

				if len(cfg.ZfsExtraDisks) > 0 {
					fmt.Printf(" %s%s[●] Dedicated Extra Disks (tank):%s %d Whole-Disk Data VDEV(s) [%s] mounted at /mnt/tank\n",
						colorGreen, colorBold, colorReset, len(cfg.ZfsExtraDisks), strings.Join(cfg.ZfsExtraDisks, ", "))
				}

				rootDisp := "Auto (64 GB on >=128G disk)"
				if cfg.RootGB > 0 {
					rootDisp = fmt.Sprintf("%d GB", cfg.RootGB)
				}
				swapDisp := "Auto (4–16 GB on >=128G disk)"
				if cfg.SwapGB < 0 {
					swapDisp = "Disabled"
				} else if cfg.SwapGB > 0 {
					swapDisp = fmt.Sprintf("%d GB", cfg.SwapGB)
				}
				fmt.Println("────────────────────────────────────────────────────────────────────────────────")
				fmt.Printf(" %s[S] Btrfs Root Size         :%s %s%s%s\n", colorBold, colorReset, colorCyan+colorBold, rootDisp, colorReset)
				fmt.Printf(" %s[W] Swap Partition Size     :%s %s%s%s\n", colorBold, colorReset, colorYellow+colorBold, swapDisp, colorReset)
				fmt.Printf(" %s[M] Remainder / Tank Type   :%s %s%s%s\n", colorBold, colorReset, colorGreen+colorBold, tailPoolModeDisplay(cfg.TailMode), colorReset)
				fmt.Printf(" %s    Snapper Rollback Engine :%s %sActive (@ + @snapshots + GRUB2 Bootable Snapshot Submenu)%s\n",
					colorBold, colorReset, colorEmerald+colorBold, colorReset)
				fmt.Printf(" %s[T] OpenZFS Pool Topology   :%s %s%s%s\n", colorBold, colorReset, colorCyan+colorBold, strings.ToUpper(cfg.ZfsTopology), colorReset)
				fmt.Println("────────────────────────────────────────────────────────────────────────────────")
				fmt.Printf(" %sControls:%s [P] Partition Editor  [S] Root GB  [W] Swap GB  [M] Remainder Type  [T] Topology  [D] Disks  [B] Back  [Enter] Next\n", colorDim, colorReset)

				key := readRawKey()
				switch key {
				case "V":
					runInstallerLogsScreen(cfg, eval, nil, reader)
				case "P":
					runPartitionEditorScreen(&cfg, primaryMB, reader)
				case "S":
					cfg.CustomPartitions = nil
					fmt.Printf("\n Enter Btrfs system root size in GB (0 = auto 64G) [%d]: ", cfg.RootGB)
					line, _ := reader.ReadString('\n')
					if v, err := strconv.Atoi(strings.TrimSpace(line)); err == nil && v >= 0 {
						cfg.RootGB = v
					}
				case "W":
					cfg.CustomPartitions = nil
					fmt.Printf("\n Enter Swap size in GB (0 = auto, -1 = disable) [%d]: ", cfg.SwapGB)
					line, _ := reader.ReadString('\n')
					if v, err := strconv.Atoi(strings.TrimSpace(line)); err == nil && v >= -1 {
						cfg.SwapGB = v
					}
				case "M":
					cfg.CustomPartitions = nil
					cfg.TailMode = cycleTailPoolMode(cfg.TailMode)
				case "T":
					topos := []string{"auto", "mirror", "raidz1", "raidz2", "raidz3", "stripe"}
					for i, t := range topos {
						if cfg.ZfsTopology == t {
							cfg.ZfsTopology = topos[(i+1)%len(topos)]
							break
						}
					}
				case "D", "B", "BACKSPACE", "LEFT":
					step = 2
				case "ENTER", "RIGHT":
					step = 4
				case "Q", "ESC", "EOF":
					return
				}
			} else {
				// Dual-Root A/B or Rolling Single-Root
				fmt.Printf(" %sConfigure System Disk Partition Layout & OpenZFS Pool (tank):%s\n\n", colorBold, colorReset)
				fmt.Println(RenderPartitionBar(layout, cfg, 64))
				fmt.Println()

				noneTitle := "No OpenZFS Partition on System Disk (100% OS & System Data)"
				if len(cfg.ZfsExtraDisks) > 0 {
					noneTitle = fmt.Sprintf("Dedicated ZFS Disks Only — Keep System Disk 100%% OS & Data (Pool 'tank' on %s)", strings.Join(cfg.ZfsExtraDisks, ", "))
				}

				remDataGB := 8
				if cfg.Edition == "k3s-storage" {
					remDataGB = 4
				}
				zfsModes := []struct {
					mode  string
					title string
				}{
					{"remainder", fmt.Sprintf("Reserve Remaining System Disk Space for OpenZFS (%d GB System Data + Remainder ZFS)", remDataGB)},
					{"split", "Split Remaining System Disk Space 50/50 between System Data & OpenZFS"},
					{"custom", fmt.Sprintf("Custom OpenZFS Partition Size on System Disk (%d GB)", cfg.CustomZfsGB)},
					{"none", noneTitle},
				}

				for i, zm := range zfsModes {
					cursor := "  "
					if i == zfsCursor {
						cursor = colorEmerald + colorBold + "➜ " + colorReset
					}
					radio := "( )"
					if cfg.ZfsAllocMode == zm.mode {
						radio = colorEmerald + colorBold + "(●)" + colorReset
					}
					fmt.Printf(" %s%s [%d] %s\n", cursor, radio, i+1, zm.title)
				}

				var dataVdevParts []string
				if layout.ZfsMB > 0 {
					dataVdevParts = append(dataVdevParts, fmt.Sprintf("System Disk ZFS Partition (%d GB)", layout.ZfsMB/1024))
				}
				if len(cfg.ZfsExtraDisks) > 0 {
					dataVdevParts = append(dataVdevParts, fmt.Sprintf("Dedicated Disks [%s]", strings.Join(cfg.ZfsExtraDisks, ", ")))
				}
				dataVdevSummary := colorDim + "Disabled (No ZFS Data VDEVs selected)" + colorReset
				if len(dataVdevParts) > 0 {
					dataVdevSummary = colorGreen + colorBold + strings.Join(dataVdevParts, " + ") + colorReset
				}

				fmt.Println("────────────────────────────────────────────────────────────────────────────────")
				fmt.Printf(" %sOpenZFS Pool 'tank' Data VDEVs:%s %s\n", colorBold, colorReset, dataVdevSummary)
				fmt.Printf(" %s[T] OpenZFS Pool Topology     :%s %s%s%s\n", colorBold, colorReset, colorCyan+colorBold, strings.ToUpper(cfg.ZfsTopology), colorReset)
				fmt.Printf(" %s[L] Dedicated /var/log Part   :%s %s\n", colorBold, colorReset, logsStatus)
				fmt.Printf(" %s    SLOG (Separate ZIL Log)   :%s %s\n", colorBold, colorReset, slogDesc)
				fmt.Printf(" %s    L2ARC (Read Cache)        :%s %s\n", colorBold, colorReset, l2arcDesc)
				fmt.Printf(" %s    Hot Spare Devices         :%s %s\n", colorBold, colorReset, spareDesc)
				fmt.Println("────────────────────────────────────────────────────────────────────────────────")
				fmt.Printf(" %sControls:%s [P] Partition Editor  [↑/↓] Move  [Space/1-4] Select  [C] Custom GB  [T] Topology  [L] /var/log  [V] Logs  [B] Back  [Enter] Next\n", colorDim, colorReset)

				key := readRawKey()
				switch key {
				case "V":
					runInstallerLogsScreen(cfg, eval, nil, reader)
				case "P":
					runPartitionEditorScreen(&cfg, primaryMB, reader)
				case "UP", "K":
					if zfsCursor > 0 {
						zfsCursor--
					}
				case "DOWN", "J":
					if zfsCursor < len(zfsModes)-1 {
						zfsCursor++
					}
				case "1", "2", "3", "4":
					idx, _ := strconv.Atoi(key)
					zfsCursor = idx - 1
					cfg.ZfsAllocMode = zfsModes[zfsCursor].mode
				case "SPACE":
					cfg.ZfsAllocMode = zfsModes[zfsCursor].mode
				case "C":
					cfg.ZfsAllocMode = "custom"
					zfsCursor = 2
					fmt.Print("\n Enter custom OpenZFS size in GB [16]: ")
					line, _ := reader.ReadString('\n')
					if val, err := strconv.Atoi(strings.TrimSpace(line)); err == nil && val >= 1 {
						cfg.CustomZfsGB = val
					}
				case "L":
					cfg.LogsEnabled = !cfg.LogsEnabled
				case "T":
					topos := []string{"auto", "mirror", "raidz1", "raidz2", "raidz3", "stripe"}
					for i, t := range topos {
						if cfg.ZfsTopology == t {
							cfg.ZfsTopology = topos[(i+1)%len(topos)]
							break
						}
					}
				case "D", "B", "BACKSPACE", "LEFT":
					step = 2
				case "ENTER", "RIGHT":
					step = 4
				case "Q", "ESC", "EOF":
					return
				}
			}

		case 4:
			renderInstallerBanner(cfg, 4)
			fmt.Printf(" %sConfigure Cryptographic Security & Appliance Identity:%s\n\n", colorBold, colorReset)

			luksBadge := colorDim + "[ ] Disabled (Standard Unencrypted Persistent Data)" + colorReset
			if cfg.LuksEnabled {
				luksBadge = colorEmerald + colorBold + "[✓] Enabled — LUKS2 AES-XTS-512 on /var/lib/eluvixos (axon_data)" + colorReset
			}

			tpmBadge := colorDim + "[ ] Disabled (Passphrase prompt on console at boot)" + colorReset
			if cfg.LuksTPM2 {
				if hasTPM2Device() {
					tpmBadge = colorEmerald + colorBold + "[✓] Enabled — Hardware TPM 2.0 (PCRs 0+2+7) Automatic Unlock" + colorReset
				} else {
					tpmBadge = colorYellow + "[✓] Requested (Warning: No /dev/tpmrm0 detected on host)" + colorReset
				}
			}

			pwStatus := colorYellow + "Default (generated on install — forced change on first web login)" + colorReset
			if cfg.AdminPassword != "" {
				pwStatus = colorEmerald + colorBold + "Custom Administrator Password Configured (scrypt)" + colorReset
			}
			keysStatus := colorDim + "None (Enter/Space to retrieve from GitHub or paste)" + colorReset
			if len(cfg.AdminSSHKeys) > 0 {
				keysStatus = fmt.Sprintf("%s%d verified key(s) -> %s%s", colorEmerald+colorBold, len(cfg.AdminSSHKeys), formatSSHKeysTarget(cfg), colorReset)
			} else if cfg.AdminGitHubUser != "" {
				keysStatus = fmt.Sprintf("%sGitHub @%s (first-boot retry) -> %s%s", colorYellow, cfg.AdminGitHubUser, formatSSHKeysTarget(cfg), colorReset)
			}
			ldapStatus := colorCyan + "Local POSIX Account (keys -> ~/.ssh/authorized_keys)" + colorReset
			if cfg.LDAPEnabled {
				if cfg.LDAPMode == "external" {
					ldapStatus = fmt.Sprintf("%sExternal LDAP/%s (%s)%s", colorEmerald+colorBold, cfg.LDAPSchema, cfg.LDAPURI, colorReset)
				} else {
					dom := cfg.LDAPDomain
					if dom == "" {
						dom = "axonwall.local"
					}
					ldapStatus = fmt.Sprintf("%sEmbedded OpenLDAP + SSSD (%s)%s", colorEmerald+colorBold, dom, colorReset)
				}
			}

			type secMenuItem struct {
				title string
				val   string
			}
			secItems := []secMenuItem{
				{"[1] LUKS2 Persistent Data Encryption", luksBadge},
				{"[2] Hardware TPM 2.0 PCR Binding", tpmBadge},
				{"[3] Appliance Hostname", colorCyan + colorBold + cfg.Hostname + colorReset},
				{"[4] First Admin Username", colorCyan + colorBold + cfg.AdminUser + colorReset},
				{"[5] Administrator & Root Password", pwStatus},
				{"[6] GitHub / SSH Public Keys", keysStatus},
				{"[7] Identity & LDAP Provisioning", ldapStatus},
			}
			if cfg.Edition == "k3s-storage" {
				roleBadge := colorEmerald + colorBold + "server" + colorReset
				if cfg.K3sRole == "agent" {
					roleBadge = colorBrightCya + colorBold + "agent" + colorReset
				}
				autoArc := ComputeDefaultZfsArcMaxMB(eval.TotalRAMMB)
				arcBadge := fmt.Sprintf("Auto (%d MiB)", autoArc)
				if cfg.ZfsArcMaxMB > 0 {
					arcBadge = fmt.Sprintf("%d MiB (Custom)", cfg.ZfsArcMaxMB)
				}
				srvDisp := cfg.K3sServerURL
				if srvDisp == "" {
					srvDisp = "(standalone)"
				}
				tokDisp := "(auto)"
				if cfg.K3sJoinToken != "" {
					tokDisp = "[REDACTED]"
				}
				secItems = append(secItems,
					secMenuItem{"[8] K3s Node Role & ARC Cap", fmt.Sprintf("%s%s%s | ARC: %s", colorCyan+colorBold, roleBadge, colorReset, arcBadge)},
					secMenuItem{"[9] K3s Server URL & Join Token", fmt.Sprintf("%s | Token: %s", srvDisp, tokDisp)},
				)
			}
			if secCursor >= len(secItems) {
				secCursor = len(secItems) - 1
			}

			for i, item := range secItems {
				cursor := "  "
				if i == secCursor {
					cursor = colorEmerald + colorBold + "➜ " + colorReset
				}
				fmt.Printf(" %s%-38s : %s\n", cursor, colorBold+item.title+colorReset, item.val)
			}

			fmt.Println("────────────────────────────────────────────────────────────────────────────────")
			maxKeyHint := "1-7"
			if len(secItems) > 7 {
				maxKeyHint = "1-9"
			}
			fmt.Printf(" %sControls:%s [↑/↓] Move  [Space/%s] Toggle/Edit  [V] Logs & Diagnostics  [B] Back  [Enter] Review & Install\n", colorDim, colorReset, maxKeyHint)

			key := readRawKey()
			switch key {
			case "V":
				runInstallerLogsScreen(cfg, eval, nil, reader)
			case "UP", "K":
				if secCursor > 0 {
					secCursor--
				}
			case "DOWN", "J":
				if secCursor < len(secItems)-1 {
					secCursor++
				}
			case "1", "2", "3", "4", "5", "6", "7", "8", "9", "SPACE":
				if key != "SPACE" {
					idx, _ := strconv.Atoi(key)
					if idx < 1 || idx > len(secItems) {
						continue
					}
					secCursor = idx - 1
				}
				switch secCursor {
				case 0:
					cfg.LuksEnabled = !cfg.LuksEnabled
					if cfg.LuksEnabled && cfg.LuksPassphrase == "" {
						pw1, _ := readPassword(reader, "\n Enter LUKS2 encryption passphrase: ")
						if pw1 != "" {
							pw2, _ := readPassword(reader, " Confirm LUKS2 encryption passphrase: ")
							if pw1 == pw2 {
								cfg.LuksPassphrase = pw1
							} else {
								fmt.Printf(" %s[!] Passphrases did not match. Disabling LUKS2.%s\n", colorRed, colorReset)
								cfg.LuksEnabled = false
								time.Sleep(1200 * time.Millisecond)
							}
						} else {
							cfg.LuksEnabled = false
						}
					}
				case 1:
					cfg.LuksTPM2 = !cfg.LuksTPM2
				case 2:
					fmt.Printf("\n Enter Appliance Hostname [%s]: ", cfg.Hostname)
					line, _ := reader.ReadString('\n')
					line = strings.TrimSpace(line)
					if line != "" && !strings.ContainsAny(line, " \t/\\;\"'") {
						cfg.Hostname = line
					}
				case 3:
					promptAdminUsername(&cfg, reader)
				case 4:
					promptAdminPassword(&cfg, reader)
				case 5:
					runGitHubKeysPrompt(&cfg, reader)
				case 6:
					runLDAPProvisionWizard(&cfg, reader)
				case 7:
					if cfg.K3sRole == "agent" {
						cfg.K3sRole = "server"
					} else {
						cfg.K3sRole = "agent"
					}
					autoArc := ComputeDefaultZfsArcMaxMB(eval.TotalRAMMB)
					fmt.Printf("\n Enter OpenZFS ARC Memory Cap in MiB (0 for Auto = %d MiB) [%d]: ", autoArc, cfg.ZfsArcMaxMB)
					line, _ := reader.ReadString('\n')
					line = strings.TrimSpace(line)
					if line != "" {
						if val, err := strconv.Atoi(line); err == nil && val >= 0 {
							cfg.ZfsArcMaxMB = val
						}
					}
				case 8:
					fmt.Printf("\n Enter K3s Control-Plane URL (e.g. https://10.0.0.1:6443, empty to clear) [%s]: ", cfg.K3sServerURL)
					line, _ := reader.ReadString('\n')
					line = strings.TrimSpace(line)
					if line == "" {
						cfg.K3sServerURL = ""
					} else if !strings.ContainsAny(line, " \t\n\r\"'") {
						cfg.K3sServerURL = line
					}
					tok, _ := readPassword(reader, " Enter K3s Cluster Join Token (empty to clear): ")
					cfg.K3sJoinToken = tok
				}
			case "B", "BACKSPACE", "LEFT":
				step = 3
			case "ENTER", "RIGHT":
				step = 5
			case "Q", "ESC", "EOF":
				return
			}

		case 5:
			renderInstallerBanner(cfg, 5)
			primaryMB := syncDiskRolesAndConfig(disks, &cfg)
			layout := ComputePartitionLayout(primaryMB, cfg)

			raidMode := "Single Disk"
			if len(cfg.SystemDisks) >= 2 {
				raidMode = fmt.Sprintf("RAID-1 Mirror (%d Disks)", len(cfg.SystemDisks))
			}

			luksSummary := "Disabled"
			if cfg.LuksEnabled {
				if cfg.LuksTPM2 {
					luksSummary = "LUKS2 AES-XTS-512 + Hardware TPM 2.0 (PCRs 0+2+7)"
				} else {
					luksSummary = "LUKS2 AES-XTS-512 (Passphrase)"
				}
			}

			archSummary := fmt.Sprintf("%s (Slot=%d GB, FS=%s)", strings.ToUpper(cfg.InstallMode), cfg.SlotMB/1024, cfg.RootFSType)
			if cfg.Edition == "edge-uki" {
				if cfg.InstallMode == "uki-dual-esp" {
					archSummary = fmt.Sprintf("Dual-ESP A/B UKI (%dM ESP-A + %dM ESP-B + cidata)", layout.EfiMB, layout.SlotBMB)
				} else {
					archSummary = fmt.Sprintf("Compact A/B UKI (%dM Shared ESP + cidata)", layout.EfiMB)
				}
			} else if cfg.InstallMode == "zbm" {
				archSummary = "ZBM All-in-ZFS Root (zroot Boot Environments, lz4)"
			} else if cfg.InstallMode == "btrfs" {
				archSummary = "Btrfs + Snapper Root (@, @snapshots, @var_log, zstd:1 + GRUB Rollback)"
			}

			zfsSummary := fmt.Sprintf("SysAlloc=%s, Topology=%s, DataDisks=%v", cfg.ZfsAllocMode, strings.ToUpper(cfg.ZfsTopology), cfg.ZfsExtraDisks)
			if cfg.InstallMode == "zbm" {
				if len(cfg.ZfsExtraDisks) > 0 {
					zfsSummary = fmt.Sprintf("zroot on System Disks + Dedicated 'tank' (%s) on %v", strings.ToUpper(cfg.ZfsTopology), cfg.ZfsExtraDisks)
				} else {
					zfsSummary = fmt.Sprintf("Unified 'zroot' Pool (100%% System Disks, Topology=%s)", strings.ToUpper(cfg.ZfsTopology))
				}
			} else if cfg.InstallMode == "btrfs" {
				if len(cfg.ZfsExtraDisks) > 0 {
					zfsSummary = fmt.Sprintf("Dedicated 'tank' (%s) on %v", strings.ToUpper(cfg.ZfsTopology), cfg.ZfsExtraDisks)
				} else {
					zfsSummary = "None (unified Btrfs + Snapper subvolume root)"
				}
			}

			fmt.Printf(" %sInstallation Summary — Ready to Image Target Storage:%s\n\n", colorBold, colorReset)
			fmt.Printf("   • %-24s : %s%s (%s)%s\n", "Appliance Edition", colorEmerald+colorBold, strings.ToUpper(cfg.Edition), cfg.OSFamily, colorReset)
			if cfg.Edition == "axonwall" {
				fmt.Printf("   • %-24s : %s%s%s\n", "Starter Packs", colorEmerald, formatStarterPacksSummary(cfg.StarterPacks), colorReset)
			}
			fmt.Printf("   • %-24s : %s%s%s\n", "Architecture", colorCyan+colorBold, archSummary, colorReset)
			fmt.Printf("   • %-24s : %s%s — %s%s\n", "System OS Disk(s)", colorBold, raidMode, strings.Join(cfg.SystemDisks, ", "), colorReset)
			fmt.Printf("   • %-24s : %s%s%s\n", "OpenZFS Storage Pool", colorGreen+colorBold, zfsSummary, colorReset)
			if len(cfg.ZfsSlogDisks) > 0 || len(cfg.ZfsL2arcDisks) > 0 || len(cfg.ZfsSpareDisks) > 0 {
				fmt.Printf("   • %-24s : %sSLOG=%v  L2ARC=%v  Spare=%v%s\n", "OpenZFS Accelerators", colorYellow+colorBold, cfg.ZfsSlogDisks, cfg.ZfsL2arcDisks, cfg.ZfsSpareDisks, colorReset)
			}
			if cfg.Edition == "k3s-storage" {
				k3sRole := cfg.K3sRole
				if k3sRole == "" {
					k3sRole = "server"
				}
				roleDisp := "server (Standalone SQLite + OpenEBS ZFS-LocalPV)"
				if k3sRole == "agent" {
					roleDisp = "agent (Cluster Storage Worker Node)"
				}
				fmt.Printf("   • %-24s : %s%s%s\n", "K3s Node Role", colorCyan+colorBold, roleDisp, colorReset)
				if cfg.K3sServerURL != "" {
					fmt.Printf("   • %-24s : %s%s%s\n", "K3s Control-Plane URL", colorCyan+colorBold, cfg.K3sServerURL, colorReset)
				}
				effArc := cfg.ZfsArcMaxMB
				arcNote := fmt.Sprintf("%d MiB (Custom)", effArc)
				if effArc <= 0 {
					effArc = ComputeDefaultZfsArcMaxMB(eval.TotalRAMMB)
					arcNote = fmt.Sprintf("Auto (%d MiB)", effArc)
				}
				fmt.Printf("   • %-24s : %s%s%s\n", "OpenZFS ARC Memory Cap", colorGreen+colorBold, arcNote, colorReset)
			}
			fmt.Printf("   • %-24s : %s%s%s\n", "Data Volume Encryption", colorMagenta+colorBold, luksSummary, colorReset)
			fmt.Printf("   • %-24s : %s%s%s\n", "First Admin Account", colorCyan+colorBold, cfg.AdminUser, colorReset)
			if len(cfg.AdminSSHKeys) > 0 {
				fmt.Printf("   • %-24s : %s%d verified key(s) -> %s%s\n", "Admin SSH Public Keys", colorEmerald+colorBold, len(cfg.AdminSSHKeys), formatSSHKeysTarget(cfg), colorReset)
			} else if cfg.AdminGitHubUser != "" {
				fmt.Printf("   • %-24s : %sGitHub @%s (first-boot retry) -> %s%s\n", "Admin SSH Public Keys", colorYellow, cfg.AdminGitHubUser, formatSSHKeysTarget(cfg), colorReset)
			} else {
				fmt.Printf("   • %-24s : %s(none)%s\n", "Admin SSH Public Keys", colorDim, colorReset)
			}
			if cfg.LDAPEnabled {
				if cfg.LDAPMode == "external" {
					fmt.Printf("   • %-24s : %sExternal LDAP (%s, %s)%s\n", "Identity Directory", colorEmerald+colorBold, cfg.LDAPSchema, cfg.LDAPURI, colorReset)
				} else {
					dom := cfg.LDAPDomain
					if dom == "" {
						dom = "axonwall.local"
					}
					fmt.Printf("   • %-24s : %sEmbedded OpenLDAP + SSSD (%s)%s\n", "Identity Directory", colorEmerald+colorBold, dom, colorReset)
				}
			} else {
				fmt.Printf("   • %-24s : %sLocal POSIX Account%s\n", "Identity Directory", colorCyan, colorReset)
			}
			fmt.Printf("   • %-24s : %s%s%s\n", "Network Interfaces", colorCyan+colorBold, formatPreInstallNetworkSummary(), colorReset)
			if cfg.KeepPartitions {
				fmt.Printf("   • %-24s : %sKeep Existing Pre-Partitioned Disk Layout%s\n", "Partition Table Mode", colorYellow+colorBold, colorReset)
			}
			fmt.Printf("   • %-24s : %s%s%s\n\n", "Appliance Hostname", colorBold, cfg.Hostname, colorReset)

			fmt.Println(RenderPartitionBar(layout, cfg, 64))
			var allTargetDisks []string
			allTargetDisks = append(allTargetDisks, cfg.SystemDisks...)
			allTargetDisks = append(allTargetDisks, cfg.ZfsExtraDisks...)
			allTargetDisks = append(allTargetDisks, cfg.ZfsSlogDisks...)
			allTargetDisks = append(allTargetDisks, cfg.ZfsL2arcDisks...)
			allTargetDisks = append(allTargetDisks, cfg.ZfsSpareDisks...)

			fmt.Println("\n────────────────────────────────────────────────────────────────────────────────")
			if wLine := renderTargetDiskWarningsLine(disks, cfg); wLine != "" {
				fmt.Print(wLine)
			}
			var layoutFitErr error
			if !cfg.KeepPartitions {
				layoutFitErr = ValidatePartitionLayoutFit(primaryMB, cfg)
				if layoutFitErr != nil {
					fmt.Printf(" %s[!] %v%s\n", colorRed+colorBold, layoutFitErr, colorReset)
				}
			}
			if cfg.KeepPartitions {
				fmt.Printf(" %sNOTE: Existing partition table on [%s] will be PRESERVED (formatting target filesystems only).%s\n",
					colorYellow+colorBold, strings.Join(allTargetDisks, ", "), colorReset)
			} else {
				fmt.Printf(" %s⚠️  WARNING: ALL EXISTING DATA ON [%s] WILL BE PERMANENTLY ERASED!%s\n",
					colorRed+colorBold, strings.Join(allTargetDisks, ", "), colorReset)
			}
			fmt.Println("────────────────────────────────────────────────────────────────────────────────")
			fmt.Printf(" %sControls:%s [I / Enter] Begin Installation Now   [V] Logs & Diagnostics   [B] Back   [W] Shell Wizard   [Q] Cancel\n", colorDim, colorReset)

			key := readRawKey()
			switch key {
			case "V":
				runInstallerLogsScreen(cfg, eval, nil, reader)
			case "B", "BACKSPACE", "LEFT":
				step = 4
			case "W":
				clearScreen()
				cmd := exec.Command("/bin/sh", installerPath, "--shell-wizard")
				cmd.Env = append(os.Environ(), "AXONWALL_REINSTALL_CONFIRMED=1")
				cmd.Stdin = os.Stdin
				cmd.Stdout = os.Stdout
				cmd.Stderr = os.Stderr
				_ = cmd.Run()
				pause(reader)
				return
			case "I", "ENTER":
				if layoutFitErr != nil {
					fmt.Printf("\n %s[!] Cannot start installation: %v%s\n", colorRed+colorBold, layoutFitErr, colorReset)
					pause(reader)
					continue
				}
				clearScreen()
				if !confirmTargetDiskOverwrite(disks, cfg, reader, os.Stdout) {
					continue
				}
				executeLiveInstallation(cfg, eval, installerPath, reader, reinstallConfirmed, true)
				return
			case "Q", "ESC", "EOF":
				return
			}
		}
	}
}

// buildLiveInstallCommand builds the axonwall-install --apply-config command,
// forwarding explicit operator reinstall/overwrite confirmations via env and flags.
func buildLiveInstallCommand(installerPath, cfgPath string, reinstallConfirmed, overwriteConfirmed bool) *exec.Cmd {
	args := []string{installerPath, "--apply-config", cfgPath}
	if overwriteConfirmed {
		args = append(args, "--force-wipe")
	}
	cmd := exec.Command("/bin/sh", args...)
	env := make([]string, 0, len(os.Environ())+3)
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "AXONWALL_INSTALL_BACKEND=") ||
			strings.HasPrefix(entry, "AXONWALL_REINSTALL_CONFIRMED=") ||
			strings.HasPrefix(entry, "ALLOW_WIPE_EXISTING=") {
			continue
		}
		env = append(env, entry)
	}
	env = append(env, "AXONWALL_INSTALL_BACKEND=1")
	if reinstallConfirmed {
		env = append(env, "AXONWALL_REINSTALL_CONFIRMED=1")
	}
	if overwriteConfirmed {
		env = append(env, "ALLOW_WIPE_EXISTING=1")
	}
	cmd.Env = env
	return cmd
}

// executeLiveInstallation writes the config file, runs axonwall-install, and renders the live progress dashboard.
func executeLiveInstallation(cfg InstallerConfig, eval HardwareEvaluation, installerPath string, reader *bufio.Reader, reinstallConfirmed, overwriteConfirmed bool) {
	if cfg.SelectivePartitions && overwriteConfirmed && cfg.SelectiveConfirm == "" {
		// confirmTargetDiskOverwrite already verified the operator typed
		// this exact phrase; forward it so the engine re-verifies it.
		cfg.SelectiveConfirm = SelectiveConfirmPhrase(SelectivePlan{Targets: cfg.SelectiveTargets})
	}
	suppressConsoleNoise()
	runDir := "/run/eluvixos"
	if err := os.MkdirAll(runDir, 0700); err != nil {
		runDir = os.TempDir()
	}
	tmpFile, err := os.CreateTemp(runDir, "axonwall-install-*.conf")
	if err != nil {
		fmt.Printf("\n%s[!] Failed to create installer configuration file: %v%s\n", colorRed, err, colorReset)
		pause(reader)
		return
	}
	cfgPath := tmpFile.Name()
	_ = tmpFile.Chmod(0600)
	content := FormatInstallerConfig(cfg)
	if _, err := tmpFile.WriteString(content); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(cfgPath)
		fmt.Printf("\n%s[!] Failed to write installer configuration: %v%s\n", colorRed, err, colorReset)
		pause(reader)
		return
	}
	_ = tmpFile.Close()
	defer func() {
		_ = os.Remove(cfgPath)
		if cfg.K3sPairBundlePath != "" {
			_ = os.Remove(cfg.K3sPairBundlePath)
		}
		if cfg.UkiPairBundlePath != "" {
			_ = os.Remove(cfg.UkiPairBundlePath)
		}
		if strings.HasPrefix(cfg.UkiSourcePath, "/run/eluvixos/uki-staged-") {
			_ = os.Remove(cfg.UkiSourcePath)
		}
	}()

	phases := []string{
		"Partitioning target disk(s) (GPT + BIOS Boot + UEFI ESP)",
		"Formatting filesystems, assembling RAID-1 & LUKS2 encryption",
		"Direct-imaging pristine EluvixOS SquashFS to Slot A",
		"Configuring fstab, crypttab, TPM 2.0, Cloud-Init & credentials",
		"Cloning Slot A into Standby Slot B & recording slot metadata",
		"Installing BIOS & UEFI GRUB2 bootloaders",
		"Bootstrapping OpenZFS storage pool (tank)",
		"Finalizing installation & flushing storage caches",
	}
	if cfg.Edition == "edge-uki" || cfg.InstallMode == "uki-compact" || cfg.InstallMode == "uki-dual-esp" {
		phases = []string{
			"Acquiring & fail-closed SHA-256/PE verifying Edge UKI (.efi)",
			"Partitioning target disk(s) (GPT + UEFI ESP A/B + cidata)",
			"Imaging verified UKI onto A/B slots across target disk(s)",
			"Seeding Cloud-Init mTLS identity, VRRP & network configuration",
			"Registering redundant UEFI boot entries & flushing caches",
		}
	} else if cfg.InstallMode == "zbm" {
		phases = []string{
			"Partitioning target disk(s) (GPT + ZFSBootMenu ESP + OpenZFS zroot)",
			"Formatting ZBM ESP & creating OpenZFS Root Pool (zroot)",
			"Direct-imaging pristine EluvixOS into ZFS Boot Environment",
			"Configuring fstab, hostid, TPM 2.0, Cloud-Init & credentials",
			"Recording Boot Environment & watchdog metadata",
			"Installing ZFSBootMenu (UEFI UKI & Legacy BIOS Syslinux — No GRUB)",
			"Configuring OpenZFS storage datasets & factory snapshot",
			"Finalizing installation & exporting ZFS pools",
		}
	} else if cfg.InstallMode == "btrfs" {
		phases = []string{
			"Partitioning target disk(s) (GPT + BIOS Boot + UEFI ESP + Btrfs)",
			"Formatting UEFI ESP & creating Btrfs volume (axon_btrfs)",
			"Creating subvolumes (@, @snapshots, @var_log) & imaging EluvixOS",
			"Configuring fstab, Snapper root profile, TPM 2.0, Cloud-Init & credentials",
			"Recording Btrfs + Snapper release metadata",
			"Installing GRUB2, taking factory snapshot #1 & syncing rollback menu",
			"Bootstrapping optional OpenZFS storage pool (tank)",
			"Finalizing installation & flushing Btrfs subvolume caches",
		}
	}

	currentPhase := 1
	totalPhases := len(phases)
	var milestoneLines []string
	var allRawLines []string
	startTime := time.Now()
	logFilePath := "/var/log/eluvixos-install.log"

	drawProgress := func(statusMsg string, finished bool, failed bool) {
		clearScreen()
		hdrColor := colorEmerald
		hdrTitle := "⚡ ELUVIXOS NEXT-GEN DIRECT-IMAGING INSTALLER — LIVE PROGRESS              "
		if failed {
			hdrColor = colorRed
			hdrTitle = "✗  ELUVIXOS INSTALLER — INSTALLATION FAILED (DO NOT BOOT TARGET DISK)      "
		}
		fmt.Printf("%s%s╔══════════════════════════════════════════════════════════════════════════════╗%s\n", hdrColor, colorBold, colorReset)
		fmt.Printf("%s%s║  %s║%s\n", hdrColor, colorBold, hdrTitle, colorReset)
		fmt.Printf("%s%s╚══════════════════════════════════════════════════════════════════════════════╝%s\n\n", hdrColor, colorBold, colorReset)

		pct := ((currentPhase - 1) * 100) / totalPhases
		if finished && !failed {
			pct = 100
		}
		barWidth := 52
		filled := (pct * barWidth) / 100
		if filled > barWidth {
			filled = barWidth
		}
		barColor := colorEmerald
		statusColor := colorCyan
		if failed {
			barColor = colorRed
			statusColor = colorRed
		}
		bar := barColor + colorBold + strings.Repeat("█", filled) + colorReset + colorDim + strings.Repeat("░", barWidth-filled) + colorReset
		elapsed := time.Since(startTime).Round(time.Second)

		fmt.Printf("  Progress: [%s] %s%3d%%%s  (%s)\n", bar, colorBold, pct, colorReset, elapsed)
		fmt.Printf("  Status  : %s%s%s\n\n", statusColor+colorBold, statusMsg, colorReset)

		fmt.Println("  Installation Phases:")
		for i, p := range phases {
			idx := i + 1
			if (finished && !failed) || idx < currentPhase {
				fmt.Printf("    %s[✓]%s %s\n", colorGreen+colorBold, colorReset, p)
			} else if idx == currentPhase {
				if failed {
					fmt.Printf("    %s[✗] %s%s\n", colorRed+colorBold, p, colorReset)
				} else {
					fmt.Printf("    %s[➜] %s%s\n", colorEmerald+colorBold, p, colorReset)
				}
			} else {
				fmt.Printf("    %s[ ] %s%s\n", colorDim, p, colorReset)
			}
		}

		fmt.Println("\n────────────────────────────────────────────────────────────────────────────────")
		if failed {
			fmt.Printf("  %sDiagnostic Output (see %s for full details):%s\n", colorRed+colorBold, logFilePath, colorReset)
			startIdx := 0
			if len(allRawLines) > 10 {
				startIdx = len(allRawLines) - 10
			}
			for _, l := range allRawLines[startIdx:] {
				fmt.Printf("   %s%s%s\n", colorRed, l, colorReset)
			}
		} else {
			fmt.Printf("  %sRecent Activity%s %s(verbose command output encapsulated in %s):%s\n",
				colorBold, colorReset, colorDim, logFilePath, colorReset)
			startIdx := 0
			if len(milestoneLines) > 6 {
				startIdx = len(milestoneLines) - 6
			}
			for _, l := range milestoneLines[startIdx:] {
				fmt.Printf("   %s%s%s\n", colorDim, l, colorReset)
			}
		}
		fmt.Println("────────────────────────────────────────────────────────────────────────────────")
	}

	drawProgress("Starting installation backend...", false, false)

	cmd := buildLiveInstallCommand(installerPath, cfgPath, reinstallConfirmed, overwriteConfirmed)
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		fmt.Printf("%s[!] Failed to attach stdout pipe: %v%s\n", colorRed, err, colorReset)
		pause(reader)
		return
	}
	cmd.Stderr = cmd.Stdout

	if err := cmd.Start(); err != nil {
		fmt.Printf("%s[!] Failed to start installer: %v%s\n", colorRed, err, colorReset)
		pause(reader)
		return
	}

	scanner := bufio.NewScanner(stdoutPipe)
	statusMsg := phases[0]
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		allRawLines = append(allRawLines, line)
		if strings.HasPrefix(line, "[PHASE:") {
			// Format: [PHASE:3/8] Message...
			closeIdx := strings.Index(line, "]")
			if closeIdx > 7 {
				ratio := line[7:closeIdx]
				parts := strings.SplitN(ratio, "/", 2)
				if len(parts) == 2 {
					if pNum, err := strconv.Atoi(parts[0]); err == nil && pNum >= 1 && pNum <= totalPhases {
						currentPhase = pNum
					}
				}
				statusMsg = strings.TrimSpace(line[closeIdx+1:])
			}
			drawProgress(statusMsg, false, false)
		} else if strings.HasPrefix(line, "[+]") || strings.HasPrefix(line, "[!]") || strings.HasPrefix(line, "[✓]") {
			milestoneLines = append(milestoneLines, line)
			drawProgress(statusMsg, false, false)
		}
	}

	err = cmd.Wait()
	if err != nil {
		failureMsg := fmt.Sprintf("Installation failed: %v", err)
		for {
			suppressConsoleNoise()
			drawProgress(failureMsg, true, true)
			fmt.Printf("\n  Press %s[V]%s to view/save full Logs & Diagnostics, or %s[Enter / Q]%s to return to Console: ",
				colorCyan+colorBold, colorReset, colorBold, colorReset)
			key := readRawKey()
			if key == "V" {
				runInstallerLogsScreen(cfg, eval, allRawLines, reader)
				continue
			}
			return
		}
	}

	for {
		suppressConsoleNoise()
		drawProgress("Installation completed! Remove installation media and reboot.", true, false)
		fmt.Printf("\n  %s[✓] EluvixOS has been installed to %s.%s\n", colorGreen+colorBold, strings.Join(cfg.SystemDisks, ", "), colorReset)
		fmt.Printf("  Press %s[R]%s to reboot now, %s[S]%s to shut down, %s[V]%s to view/save Logs & Diagnostics, or %s[Enter]%s for Console: ",
			colorEmerald+colorBold, colorReset, colorEmerald+colorBold, colorReset, colorCyan+colorBold, colorReset, colorBold, colorReset)

		key := readRawKey()
		if key == "V" {
			runInstallerLogsScreen(cfg, eval, allRawLines, reader)
			continue
		}
		if key == "R" {
			fmt.Println("\n  Rebooting appliance...")
			_ = exec.Command("systemctl", "--no-ask-password", "reboot").Run()
			_ = exec.Command("/sbin/reboot").Run()
			_ = exec.Command("reboot").Run()
			for {
				time.Sleep(1 * time.Second)
			}
		}
		if key == "S" {
			fmt.Println("\n  Shutting down appliance...")
			_ = exec.Command("systemctl", "--no-ask-password", "poweroff").Run()
			_ = exec.Command("/sbin/poweroff").Run()
			_ = exec.Command("poweroff").Run()
			for {
				time.Sleep(1 * time.Second)
			}
		}
		return
	}
}

// RunUnattendedInstall executes zero-touch Cloud-Init installation and streams progress to stdout.
func RunUnattendedInstall() error {
	_ = os.MkdirAll("/run", 0755)
	if lockFile, err := os.OpenFile("/run/eluvixos-unattended.lock", os.O_CREATE|os.O_RDWR, 0600); err == nil {
		defer lockFile.Close()
		if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			// Another console instance (e.g. tty1 vs ttyS0) is already executing the unattended installer
			for {
				time.Sleep(5 * time.Second)
			}
		}
	}
	cmd := exec.Command("/bin/sh", "/usr/local/bin/axonwall-install", "--unattended")
	cmd.Env = append(os.Environ(), "AXONWALL_INSTALL_BACKEND=1")
	cmd.Stdin = os.Stdin
	cmd.Stdout = io.Writer(os.Stdout)
	cmd.Stderr = io.Writer(os.Stderr)
	return cmd.Run()
}

type k3sPairRedeemRequest struct {
	Code                  string `json:"code"`
	ObservedTlsCertSha256 string `json:"observedTlsCertSha256"`
	Hostname              string `json:"hostname"`
	NodeIp                string `json:"nodeIp"`
	Arch                  string `json:"arch"`
	HasZfsPool            bool   `json:"hasZfsPool"`
}

type k3sPairRedeemResponse struct {
	SessionID              string   `json:"sessionId"`
	ClusterName            string   `json:"clusterName"`
	Role                   string   `json:"role"`
	Preset                 string   `json:"preset"`
	ServerUrl              string   `json:"serverUrl"`
	JoinToken              string   `json:"joinToken"`
	K3sBinarySha256        string   `json:"k3sBinarySha256"`
	BinaryTicket           string   `json:"binaryTicket"`
	ClusterCidrs           []string `json:"clusterCidrs"`
	NodeLabels             []string `json:"nodeLabels"`
	NodeTaints             []string `json:"nodeTaints"`
	EnableServiceLb        bool     `json:"enableServiceLb"`
	AdminSshAuthorizedKeys []string `json:"adminSshAuthorizedKeys"`
	Error                  string   `json:"error,omitempty"`
	Message                string   `json:"message,omitempty"`
}

func parseDefaultGatewayFromProcNetRoute(r io.Reader) string {
	scanner := bufio.NewScanner(r)
	first := true
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if first {
			first = false
			if strings.HasPrefix(line, "Iface") {
				continue
			}
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		if fields[1] != "00000000" || fields[2] == "00000000" || len(fields[2]) != 8 {
			continue
		}
		val, err := strconv.ParseUint(fields[2], 16, 32)
		if err != nil {
			continue
		}
		ip := net.IPv4(byte(val&0xff), byte((val>>8)&0xff), byte((val>>16)&0xff), byte((val>>24)&0xff))
		return ip.String()
	}
	return ""
}

func detectDefaultIPv4Gateway() string {
	f, err := os.Open("/proc/net/route")
	if err == nil {
		defer f.Close()
		if gw := parseDefaultGatewayFromProcNetRoute(f); gw != "" {
			return gw
		}
	}
	out, err := exec.Command("ip", "-4", "route", "show", "default").Output()
	if err == nil {
		fields := strings.Fields(string(out))
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "via" && net.ParseIP(fields[i+1]) != nil {
				return fields[i+1]
			}
		}
	}
	return ""
}

func detectPrimaryNodeIPv4() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() {
			continue
		}
		if ip4 := ipNet.IP.To4(); ip4 != nil && !ip4.IsLinkLocalUnicast() {
			return ip4.String()
		}
	}
	return ""
}

func normalizePairServerTarget(raw string) (string, string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", fmt.Errorf("control-plane address is required")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return "", "", fmt.Errorf("control-plane address must not contain whitespace")
	}
	if strings.HasPrefix(strings.ToLower(s), "http://") {
		return "", "", fmt.Errorf("plaintext http:// is forbidden for pairing; use https:// or host[:port]")
	}
	if strings.HasPrefix(strings.ToLower(s), "https://") {
		s = s[len("https://"):]
	}
	if slash := strings.IndexByte(s, '/'); slash >= 0 {
		s = s[:slash]
	}
	if s == "" {
		return "", "", fmt.Errorf("empty host in control-plane address")
	}
	if h, p, err := net.SplitHostPort(s); err == nil {
		if h == "" {
			return "", "", fmt.Errorf("empty host in %q", raw)
		}
		pNum, pErr := strconv.Atoi(p)
		if pErr != nil || pNum < 1 || pNum > 65535 {
			return "", "", fmt.Errorf("invalid port %q", p)
		}
		return strings.Trim(h, "[]"), p, nil
	}
	return strings.Trim(s, "[]"), "", nil
}

func normalizePairingCode6(raw string) (string, error) {
	cleaned := strings.TrimSpace(raw)
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	cleaned = strings.ReplaceAll(cleaned, " ", "")
	if len(cleaned) != 6 {
		return "", fmt.Errorf("pairing code must be exactly 6 digits (e.g. 123-456)")
	}
	for i := 0; i < 6; i++ {
		if cleaned[i] < '0' || cleaned[i] > '9' {
			return "", fmt.Errorf("pairing code must contain only digits")
		}
	}
	return cleaned[:3] + "-" + cleaned[3:], nil
}

func computeCertSHA256AndSAS(cert *x509.Certificate) (string, string) {
	if cert == nil {
		return "", ""
	}
	sum := sha256.Sum256(cert.Raw)
	hexStr := hex.EncodeToString(sum[:])
	upper := strings.ToUpper(hexStr)
	sas := upper[:4] + "-" + upper[4:8]
	return hexStr, sas
}

func probeK3sPairServerTLS(rawServer string) (string, *x509.Certificate, string, string, error) {
	host, port, err := normalizePairServerTarget(rawServer)
	if err != nil {
		return "", nil, "", "", err
	}
	ports := []string{"443", "3000", "2966"}
	if port != "" {
		ports = []string{port}
	}
	var lastErr error
	for _, p := range ports {
		addr := net.JoinHostPort(host, p)
		tlsCfg := &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // probing leaf cert for explicit SAS verification and pinning
			MinVersion:         tls.VersionTLS12,
		}
		if net.ParseIP(host) == nil {
			tlsCfg.ServerName = host
		}
		conn, dialErr := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr, tlsCfg)
		if dialErr != nil {
			lastErr = dialErr
			continue
		}
		certs := conn.ConnectionState().PeerCertificates
		_ = conn.Close()
		if len(certs) == 0 {
			lastErr = fmt.Errorf("no peer certificate presented by %s", addr)
			continue
		}
		shaHex, sas := computeCertSHA256AndSAS(certs[0])
		return addr, certs[0], shaHex, sas, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no TLS ports responded")
	}
	return "", nil, "", "", fmt.Errorf("failed TLS handshake with %s: %w", host, lastErr)
}

func buildPinnedTLSClient(pinnedCert *x509.Certificate) *http.Client {
	expectedRaw := append([]byte(nil), pinnedCert.Raw...)
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // verified explicitly below via pinned leaf certificate comparison
			MinVersion:         tls.VersionTLS12,
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 || !bytes.Equal(rawCerts[0], expectedRaw) {
					return fmt.Errorf("TLS leaf certificate changed during pairing (possible MITM)")
				}
				return nil
			},
		},
	}
	return &http.Client{
		Transport: tr,
		Timeout:   20 * time.Second,
	}
}

func redeemK3sPairCode(client *http.Client, baseURL string, req k3sPairRedeemRequest) ([]byte, k3sPairRedeemResponse, error) {
	bodyBytes, err := json.Marshal(req)
	if err != nil {
		return nil, k3sPairRedeemResponse{}, err
	}
	httpReq, err := http.NewRequest(http.MethodPost, strings.TrimRight(baseURL, "/")+"/api/v1/k3s/pair/redeem", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, k3sPairRedeemResponse{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, k3sPairRedeemResponse{}, err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return nil, k3sPairRedeemResponse{}, err
	}
	var parsed k3sPairRedeemResponse
	_ = json.Unmarshal(respBytes, &parsed)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := parsed.Error
		if msg == "" {
			msg = parsed.Message
		}
		if msg == "" {
			msg = resp.Status
		}
		return nil, k3sPairRedeemResponse{}, fmt.Errorf("HTTP %d: %s", resp.StatusCode, msg)
	}
	if parsed.ServerUrl == "" || parsed.JoinToken == "" {
		return nil, k3sPairRedeemResponse{}, fmt.Errorf("pairing response missing serverUrl or joinToken")
	}
	if parsed.Role == "" {
		parsed.Role = "agent"
	}
	return respBytes, parsed, nil
}

func writeK3sPairBundleFile(dir string, rawJSON []byte, pairServer string, observedSHA256 string) (string, error) {
	if dir == "" {
		dir = "/run/eluvixos"
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	payload := map[string]any{}
	if err := json.Unmarshal(rawJSON, &payload); err != nil {
		return "", fmt.Errorf("invalid bundle JSON: %w", err)
	}
	if _, exists := payload["pairServer"]; !exists && pairServer != "" {
		payload["pairServer"] = pairServer
	}
	if _, exists := payload["observedTlsCertSha256"]; !exists && observedSHA256 != "" {
		payload["observedTlsCertSha256"] = observedSHA256
	}
	outBytes, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, "k3s-pair-*.json")
	if err != nil {
		return "", err
	}
	path := f.Name()
	if err := f.Chmod(0600); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", err
	}
	if _, err := f.Write(outBytes); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

func runK3sPairWizard(cfg *InstallerConfig, eval HardwareEvaluation, reader *bufio.Reader) {
	if cfg == nil {
		return
	}
	defaultSrv := cfg.K3sPairServer
	if defaultSrv == "" {
		defaultSrv = detectDefaultIPv4Gateway()
	}
	if defaultSrv == "" {
		defaultSrv = "192.168.1.1"
	}

	fmt.Printf("\n %s=== K3s Cluster LAN Pairing (6-Digit Single-Use Code) ===%s\n", colorCyan+colorBold, colorReset)
	fmt.Printf(" Enter EluvixOS control-plane IP/hostname [%s]: ", defaultSrv)
	srvLine, _ := reader.ReadString('\n')
	srvLine = strings.TrimSpace(srvLine)
	if srvLine == "" {
		srvLine = defaultSrv
	}

	fmt.Printf(" Probing TLS certificate on %s...\n", srvLine)
	resolvedAddr, leafCert, shaHex, sas, err := probeK3sPairServerTLS(srvLine)
	if err != nil {
		fmt.Printf(" %s[!] %v%s\n", colorRed+colorBold, err, colorReset)
		pause(reader)
		return
	}

	fmt.Printf("\n   Endpoint   : %shttps://%s%s\n", colorCyan+colorBold, resolvedAddr, colorReset)
	fmt.Printf("   TLS SAS    : %s%s%s\n", colorEmerald+colorBold, sas, colorReset)
	fmt.Printf("   SHA-256    : %s%s%s\n\n", colorDim, shaHex, colorReset)
	fmt.Print(" Confirm TLS SAS matches EluvixOS Web UI [y/N]: ")
	confirmLine, _ := reader.ReadString('\n')
	if !strings.EqualFold(strings.TrimSpace(confirmLine), "y") && !strings.EqualFold(strings.TrimSpace(confirmLine), "yes") {
		fmt.Printf(" %s[!] Pairing cancelled (TLS SAS not confirmed).%s\n", colorYellow, colorReset)
		pause(reader)
		return
	}

	fmt.Print(" Enter 6-digit pairing code (NNN-NNN): ")
	codeLine, _ := reader.ReadString('\n')
	normCode, codeErr := normalizePairingCode6(codeLine)
	if codeErr != nil {
		fmt.Printf(" %s[!] %v%s\n", colorRed+colorBold, codeErr, colorReset)
		pause(reader)
		return
	}

	hn := strings.TrimSpace(cfg.Hostname)
	if hn == "" {
		hn, _ = os.Hostname()
	}
	if hn == "" {
		hn = "axonwall-storage"
	}
	hasZfs := len(cfg.ZfsExtraDisks) > 0 || cfg.ZfsAllocMode != "none" || cfg.InstallMode == "zbm" || eval.ZfsPoolSummary != ""

	client := buildPinnedTLSClient(leafCert)
	rawJSON, parsed, err := redeemK3sPairCode(client, "https://"+resolvedAddr, k3sPairRedeemRequest{
		Code:                  normCode,
		ObservedTlsCertSha256: shaHex,
		Hostname:              hn,
		NodeIp:                detectPrimaryNodeIPv4(),
		Arch:                  runtime.GOARCH,
		HasZfsPool:            hasZfs,
	})
	if err != nil {
		fmt.Printf(" %s[!] Pairing failed: %v%s\n", colorRed+colorBold, err, colorReset)
		pause(reader)
		return
	}

	runDir := "/run/eluvixos"
	if err := os.MkdirAll(runDir, 0700); err != nil {
		runDir = os.TempDir()
	}
	bundlePath, err := writeK3sPairBundleFile(runDir, rawJSON, resolvedAddr, shaHex)
	if err != nil {
		fmt.Printf(" %s[!] Failed to stage pairing bundle: %v%s\n", colorRed+colorBold, err, colorReset)
		pause(reader)
		return
	}
	if cfg.K3sPairBundlePath != "" && cfg.K3sPairBundlePath != bundlePath {
		_ = os.Remove(cfg.K3sPairBundlePath)
	}

	role := strings.ToLower(strings.TrimSpace(parsed.Role))
	if role != "server" {
		role = "agent"
	}
	cfg.K3sRole = role
	cfg.K3sServerURL = parsed.ServerUrl
	cfg.K3sJoinToken = parsed.JoinToken
	cfg.K3sPairServer = resolvedAddr
	cfg.K3sPairBundlePath = bundlePath
	cfg.K3sPairSummary = fmt.Sprintf("Paired -> %s (%s, SAS %s)", parsed.ServerUrl, role, sas)

	fmt.Printf("\n %s[✓] %s%s\n", colorGreen+colorBold, cfg.K3sPairSummary, colorReset)
	pause(reader)
}

func cycleUkiSku(cfg *InstallerConfig) {
	skus := []string{
		"sku-vm-virtio",
		"sku-x86-intel-n100-i226",
		"sku-x86-enterprise-10g-25g",
		"sku-arm64-router",
	}
	for i, s := range skus {
		if cfg.UkiSku == s {
			cfg.UkiSku = skus[(i+1)%len(skus)]
			return
		}
	}
	cfg.UkiSku = skus[0]
}

// discoverAttachedEfiFiles scans attached non-target block partitions and /mnt /media mounts for custom `.efi` builds.
func discoverAttachedEfiFiles(excludeDisks []string) []string {
	excl := make(map[string]bool)
	for _, d := range excludeDisks {
		excl[filepath.Clean(d)] = true
	}
	var results []string
	seen := make(map[string]bool)
	scanDir := func(dir, prefixLabel string) {
		for _, sub := range []string{"", "efi", "EFI", "axonwall"} {
			search := dir
			if sub != "" {
				search = filepath.Join(dir, sub)
			}
			matches, err := filepath.Glob(filepath.Join(search, "*.efi"))
			if err != nil {
				continue
			}
			for _, m := range matches {
				spec := m
				if prefixLabel != "" {
					rel, _ := filepath.Rel(dir, m)
					spec = prefixLabel + ":" + "/" + filepath.ToSlash(rel)
				}
				if !seen[spec] {
					seen[spec] = true
					results = append(results, spec)
				}
			}
		}
	}

	for _, root := range []string{"/media", "/mnt"} {
		if entries, err := os.ReadDir(root); err == nil {
			for _, ent := range entries {
				if ent.IsDir() {
					scanDir(filepath.Join(root, ent.Name()), "")
				}
			}
		}
	}

	lsblkOut, err := exec.Command("lsblk", "-ln", "-p", "-o", "NAME,TYPE,MOUNTPOINT").Output()
	if err == nil {
		for _, line := range strings.Split(string(lsblkOut), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 || fields[1] != "part" {
				continue
			}
			partDev := fields[0]
			isTarget := false
			for td := range excl {
				if partDev == td || isPartitionOfDisk(partDev, td) {
					isTarget = true
					break
				}
			}
			if isTarget {
				continue
			}
			if len(fields) >= 3 && fields[2] != "" {
				scanDir(fields[2], "")
				continue
			}
			tmpMnt, mErr := os.MkdirTemp("", "uki-scan-")
			if mErr != nil {
				continue
			}
			if exec.Command("mount", "-o", "ro", partDev, tmpMnt).Run() == nil {
				scanDir(tmpMnt, partDev)
				_ = exec.Command("umount", tmpMnt).Run()
			}
			_ = os.RemoveAll(tmpMnt)
		}
	}
	return results
}

func runUkiSourceWizard(cfg *InstallerConfig, reader *bufio.Reader) {
	if cfg == nil {
		return
	}
	clearScreen()
	fmt.Printf("\n %s=== Edge UKI Image Acquisition Source ===%s\n\n", colorCyan+colorBold, colorReset)
	fmt.Println("  [1] Network Download / Paired Hub (requires live network interface)")
	fmt.Println("      Downloads official v<ver> GitHub SKU .efi or custom HTTPS URL,")
	fmt.Println("      or streams a custom Hub-built UKI during 6-digit cluster pairing.")
	fmt.Println("  [2] Attached Device / Custom Local .efi File (USB, ISO, local partition)")
	fmt.Println("      Uses a custom monolithic UKI built via build-edge-uki.sh / UKI Studio.")
	fmt.Print("\n Choice [1-2]: ")
	choice, _ := reader.ReadString('\n')
	switch strings.TrimSpace(choice) {
	case "2":
		cfg.UkiSourceMode = "local"
		found := discoverAttachedEfiFiles(cfg.SystemDisks)
		if len(found) > 0 {
			fmt.Println("\n Discovered .efi files on attached media:")
			for i, p := range found {
				fmt.Printf("   [%d] %s\n", i+1, p)
			}
		}
		fmt.Printf("\n Enter index [1-%d] or path (/path/to/uki.efi or /dev/sdXN:/uki.efi): ", len(found))
		raw, _ := reader.ReadString('\n')
		raw = strings.TrimSpace(raw)
		if idx, err := strconv.Atoi(raw); err == nil && idx >= 1 && idx <= len(found) {
			cfg.UkiSourcePath = found[idx-1]
		} else if raw != "" {
			cfg.UkiSourcePath = raw
		}
		fmt.Print(" Optional expected SHA-256 (Enter to check <file>.sha256 or skip if unsigned local): ")
		shaLine, _ := reader.ReadString('\n')
		cfg.UkiExpectedSHA256 = strings.ToLower(strings.TrimSpace(shaLine))
	case "1":
		cfg.UkiSourceMode = "network"
		cfg.UkiSourcePath = ""
		fmt.Print("\n Custom HTTPS URL (Enter for Paired Hub stream or official release): ")
		urlLine, _ := reader.ReadString('\n')
		cfg.UkiDownloadURL = strings.TrimSpace(urlLine)
		if cfg.UkiDownloadURL != "" {
			fmt.Print(" Optional expected SHA-256 (Enter to fetch <url>.sha256): ")
			shaLine, _ := reader.ReadString('\n')
			cfg.UkiExpectedSHA256 = strings.ToLower(strings.TrimSpace(shaLine))
		}
	}
}

type fleetUkiPairRedeemResponse struct {
	SessionID          string `json:"sessionId"`
	NodeID             string `json:"nodeId"`
	EdgeRole           string `json:"edgeRole"`
	SkuProfile         string `json:"skuProfile"`
	HubURL             string `json:"hubUrl"`
	ZtpToken           string `json:"ztpToken"`
	CaCertPem          string `json:"caCertPem"`
	ClientCertPem      string `json:"clientCertPem"`
	ClientKeyPem       string `json:"clientKeyPem"`
	UkiBinaryAvailable bool   `json:"ukiBinaryAvailable"`
	UkiBinaryTicket    string `json:"ukiBinaryTicket,omitempty"`
	UkiSha256          string `json:"ukiSha256,omitempty"`
	UkiFilename        string `json:"ukiFilename,omitempty"`
	OfficialReleaseURL string `json:"officialReleaseUrl"`
	Error              string `json:"error,omitempty"`
}

func redeemFleetUkiPairCode(client *http.Client, baseURL string, req k3sPairRedeemRequest) ([]byte, fleetUkiPairRedeemResponse, error) {
	bodyBytes, err := json.Marshal(req)
	if err != nil {
		return nil, fleetUkiPairRedeemResponse{}, err
	}
	httpReq, err := http.NewRequest(http.MethodPost, strings.TrimRight(baseURL, "/")+"/api/v1/fleet/pair/redeem", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, fleetUkiPairRedeemResponse{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, fleetUkiPairRedeemResponse{}, err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return nil, fleetUkiPairRedeemResponse{}, err
	}
	var parsed fleetUkiPairRedeemResponse
	_ = json.Unmarshal(respBytes, &parsed)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := parsed.Error
		if msg == "" {
			msg = resp.Status
		}
		return nil, fleetUkiPairRedeemResponse{}, fmt.Errorf("HTTP %d: %s", resp.StatusCode, msg)
	}
	if parsed.HubURL == "" || parsed.ZtpToken == "" {
		return nil, fleetUkiPairRedeemResponse{}, fmt.Errorf("pairing response missing hubUrl or ztpToken")
	}
	return respBytes, parsed, nil
}

func streamFleetUkiBinary(client *http.Client, baseURL, ticket, expectedSha256, runDir string) (string, string, error) {
	if runDir == "" {
		runDir = "/run/eluvixos"
	}
	if err := os.MkdirAll(runDir, 0700); err != nil {
		return "", "", err
	}
	httpReq, err := http.NewRequest(http.MethodGet, strings.TrimRight(baseURL, "/")+"/api/v1/fleet/pair/uki", nil)
	if err != nil {
		return "", "", err
	}
	httpReq.Header.Set("Authorization", "Bearer "+ticket)
	resp, err := client.Do(httpReq)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", fmt.Errorf("UKI binary download failed with HTTP %d", resp.StatusCode)
	}

	tmpF, err := os.CreateTemp(runDir, "uki-staged-*.efi")
	if err != nil {
		return "", "", err
	}
	outPath := tmpF.Name()
	_ = tmpF.Chmod(0600)

	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmpF, h), io.LimitReader(resp.Body, 512*1024*1024)); err != nil {
		_ = tmpF.Close()
		_ = os.Remove(outPath)
		return "", "", err
	}
	_ = tmpF.Close()

	hdr := make([]byte, 2)
	if rf, rErr := os.Open(outPath); rErr == nil {
		_, _ = rf.Read(hdr)
		_ = rf.Close()
	}
	if hdr[0] != 'M' || hdr[1] != 'Z' {
		_ = os.Remove(outPath)
		return "", "", fmt.Errorf("downloaded UKI failed PE 'MZ' header verification")
	}

	actualSha := hex.EncodeToString(h.Sum(nil))
	headerSha := strings.ToLower(strings.TrimSpace(resp.Header.Get("X-Axonwall-UKI-SHA256")))
	if expectedSha256 != "" && !strings.EqualFold(actualSha, expectedSha256) {
		_ = os.Remove(outPath)
		return "", "", fmt.Errorf("UKI SHA-256 mismatch: expected %s, got %s", expectedSha256, actualSha)
	}
	if headerSha != "" && !strings.EqualFold(actualSha, headerSha) {
		_ = os.Remove(outPath)
		return "", "", fmt.Errorf("UKI SHA-256 mismatch against X-Axonwall-UKI-SHA256 header")
	}
	return outPath, actualSha, nil
}

func runFleetUkiPairWizard(cfg *InstallerConfig, reader *bufio.Reader) {
	if cfg == nil {
		return
	}
	defaultSrv := cfg.UkiPairServer
	if defaultSrv == "" {
		defaultSrv = detectDefaultIPv4Gateway()
	}
	if defaultSrv == "" {
		defaultSrv = "192.168.1.1"
	}

	fmt.Printf("\n %s=== Edge UKI Cluster Pairing (6-Digit Single-Use Code) ===%s\n", colorCyan+colorBold, colorReset)
	fmt.Printf(" Enter EluvixOS Hub IP/hostname [%s]: ", defaultSrv)
	srvLine, _ := reader.ReadString('\n')
	srvLine = strings.TrimSpace(srvLine)
	if srvLine == "" {
		srvLine = defaultSrv
	}

	fmt.Printf(" Probing TLS certificate on %s...\n", srvLine)
	resolvedAddr, leafCert, shaHex, sas, err := probeK3sPairServerTLS(srvLine)
	if err != nil {
		fmt.Printf(" %s[!] %v%s\n", colorRed+colorBold, err, colorReset)
		pause(reader)
		return
	}
	sas12 := sas
	if len(shaHex) >= 12 {
		up := strings.ToUpper(shaHex)
		sas12 = up[0:4] + "-" + up[4:8] + "-" + up[8:12]
	}

	fmt.Printf("\n   Endpoint   : %shttps://%s%s\n", colorCyan+colorBold, resolvedAddr, colorReset)
	fmt.Printf("   TLS SAS    : %s%s%s\n", colorEmerald+colorBold, sas12, colorReset)
	fmt.Printf("   SHA-256    : %s%s%s\n\n", colorDim, shaHex, colorReset)
	fmt.Print(" Confirm TLS SAS matches EluvixOS Web UI [y/N]: ")
	confirmLine, _ := reader.ReadString('\n')
	if !strings.EqualFold(strings.TrimSpace(confirmLine), "y") && !strings.EqualFold(strings.TrimSpace(confirmLine), "yes") {
		fmt.Printf(" %s[!] Pairing cancelled (TLS SAS not confirmed).%s\n", colorYellow, colorReset)
		pause(reader)
		return
	}

	fmt.Print(" Enter 6-digit pairing code (NNN-NNN): ")
	codeLine, _ := reader.ReadString('\n')
	normCode, codeErr := normalizePairingCode6(codeLine)
	if codeErr != nil {
		fmt.Printf(" %s[!] %v%s\n", colorRed+colorBold, codeErr, colorReset)
		pause(reader)
		return
	}

	hn := strings.TrimSpace(cfg.Hostname)
	if hn == "" {
		hn, _ = os.Hostname()
	}
	if hn == "" {
		hn = "axonwall-edge"
	}

	client := buildPinnedTLSClient(leafCert)
	baseURL := "https://" + resolvedAddr
	rawJSON, parsed, err := redeemFleetUkiPairCode(client, baseURL, k3sPairRedeemRequest{
		Code:                  normCode,
		ObservedTlsCertSha256: shaHex,
		Hostname:              hn,
		NodeIp:                detectPrimaryNodeIPv4(),
		Arch:                  runtime.GOARCH,
	})
	if err != nil {
		fmt.Printf(" %s[!] Pairing failed: %v%s\n", colorRed+colorBold, err, colorReset)
		pause(reader)
		return
	}

	runDir := "/run/eluvixos"
	if err := os.MkdirAll(runDir, 0700); err != nil {
		runDir = os.TempDir()
	}
	f, err := os.CreateTemp(runDir, "uki-pair-*.json")
	if err != nil {
		fmt.Printf(" %s[!] Failed creating pairing bundle file: %v%s\n", colorRed+colorBold, err, colorReset)
		pause(reader)
		return
	}
	bundlePath := f.Name()
	_ = f.Chmod(0600)
	_, wErr := f.Write(rawJSON)
	_ = f.Close()
	if wErr != nil {
		_ = os.Remove(bundlePath)
		fmt.Printf(" %s[!] Failed writing pairing bundle: %v%s\n", colorRed+colorBold, wErr, colorReset)
		pause(reader)
		return
	}
	if cfg.UkiPairBundlePath != "" && cfg.UkiPairBundlePath != bundlePath {
		_ = os.Remove(cfg.UkiPairBundlePath)
	}

	if parsed.SkuProfile != "" {
		cfg.UkiSku = parsed.SkuProfile
	}
	if parsed.NodeID != "" {
		cfg.Hostname = parsed.NodeID
	}
	cfg.UkiPairServer = resolvedAddr
	cfg.UkiPairBundlePath = bundlePath

	if parsed.UkiBinaryAvailable && parsed.UkiBinaryTicket != "" {
		fmt.Printf(" Streaming verified Hub UKI (%s)...\n", parsed.UkiFilename)
		stagedPath, stagedSha, sErr := streamFleetUkiBinary(client, baseURL, parsed.UkiBinaryTicket, parsed.UkiSha256, runDir)
		if sErr != nil {
			fmt.Printf(" %s[!] Failed streaming Hub UKI (.efi): %v%s\n", colorRed+colorBold, sErr, colorReset)
			pause(reader)
			return
		}
		if strings.HasPrefix(cfg.UkiSourcePath, "/run/eluvixos/uki-staged-") && cfg.UkiSourcePath != stagedPath {
			_ = os.Remove(cfg.UkiSourcePath)
		}
		cfg.UkiSourceMode = "local"
		cfg.UkiSourcePath = stagedPath
		cfg.UkiExpectedSHA256 = stagedSha
		cfg.UkiPairSummary = fmt.Sprintf("Paired -> %s (%s, Hub UKI streamed, SAS %s)", parsed.NodeID, parsed.EdgeRole, sas)
	} else {
		cfg.UkiSourceMode = "network"
		cfg.UkiDownloadURL = parsed.OfficialReleaseURL
		cfg.UkiPairSummary = fmt.Sprintf("Paired -> %s (%s, GitHub release download, SAS %s)", parsed.NodeID, parsed.EdgeRole, sas)
	}

	fmt.Printf("\n %s[✓] %s%s\n", colorGreen+colorBold, cfg.UkiPairSummary, colorReset)
	pause(reader)
}
