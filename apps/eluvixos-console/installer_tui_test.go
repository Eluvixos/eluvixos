package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestFilterCandidateDisks(t *testing.T) {
	input := []DiskDevice{
		{Name: "loop0", Path: "/dev/loop0", SizeMB: 8192},
		{Name: "sr0", Path: "/dev/sr0", SizeMB: 4096},
		{Name: "zram0", Path: "/dev/zram0", SizeMB: 4096},
		{Name: "sda", Path: "/dev/sda", SizeMB: 1024},                 // too small (<2 GiB)
		{Name: "sdb", Path: "/dev/sdb", SizeMB: 16384, Mounted: true}, // mounted live USB
		{Name: "nvme1n1", Path: "/dev/nvme1n1", SizeMB: 65536},
		{Name: "nvme0n1", Path: "/dev/nvme0n1", SizeMB: 65536},
	}

	got := FilterCandidateDisks(input)
	if len(got) != 2 {
		t.Fatalf("expected 2 candidate disks, got %d", len(got))
	}
	if got[0].Path != "/dev/nvme0n1" || got[1].Path != "/dev/nvme1n1" {
		t.Errorf("unexpected disk order: %+v", got)
	}
}

func TestComputePartitionLayout(t *testing.T) {
	cfg := DefaultInstallerConfig()
	cfg.InstallMode = "ab"
	cfg.SlotMB = 4096
	cfg.ZfsAllocMode = "remainder"
	cfg.LogsEnabled = true
	cfg.LogsGB = 8

	// 64 GiB (65536 MiB) disk
	layout := ComputePartitionLayout(65536, cfg)
	if layout.EfiMB != 260 {
		t.Errorf("expected EfiMB=260, got %d", layout.EfiMB)
	}
	if layout.SlotAMB != 4096 || layout.SlotBMB != 4096 {
		t.Errorf("expected SlotA/SlotB=4096, got %d/%d", layout.SlotAMB, layout.SlotBMB)
	}
	if layout.LogsMB != 8192 {
		t.Errorf("expected LogsMB=8192, got %d", layout.LogsMB)
	}
	if layout.DataMB != 8192 {
		t.Errorf("expected DataMB=8192 in remainder mode, got %d", layout.DataMB)
	}
	if layout.ZfsMB <= 0 {
		t.Errorf("expected positive ZfsMB on 64 GiB disk, got %d", layout.ZfsMB)
	}

	// Rolling mode should have SlotBMB == 0
	cfg.InstallMode = "rolling"
	rollingLayout := ComputePartitionLayout(65536, cfg)
	if rollingLayout.SlotBMB != 0 {
		t.Errorf("expected SlotBMB=0 in rolling mode, got %d", rollingLayout.SlotBMB)
	}
}

func TestRenderPartitionBarAndFormatConfig(t *testing.T) {
	cfg := DefaultInstallerConfig()
	cfg.Edition = "vault"
	cfg.SystemDisks = []string{"/dev/nvme0n1", "/dev/nvme1n1"}
	cfg.LuksEnabled = true
	cfg.LuksTPM2 = true
	cfg.LuksPassphrase = "s3cr3t'pass"
	cfg.LogsEnabled = true

	layout := ComputePartitionLayout(65536, cfg)
	bar := RenderPartitionBar(layout, cfg, 60)
	if !strings.Contains(bar, "Slot A") || !strings.Contains(bar, "Slot B") || !strings.Contains(bar, "Data[LUKS2]") {
		t.Errorf("RenderPartitionBar missing expected labels: %s", bar)
	}

	serialized := FormatInstallerConfig(cfg)
	if !strings.Contains(serialized, "INSTALL_EDITION='vault'") {
		t.Errorf("expected INSTALL_EDITION='vault' in serialized config:\n%s", serialized)
	}
	if !strings.Contains(serialized, "SYSTEM_DISKS='/dev/nvme0n1 /dev/nvme1n1'") {
		t.Errorf("unexpected SYSTEM_DISKS in serialized config:\n%s", serialized)
	}
	if !strings.Contains(serialized, "LUKS_ENABLED=1") || !strings.Contains(serialized, "LUKS_TPM2=1") {
		t.Errorf("expected LUKS_ENABLED=1 and LUKS_TPM2=1 in serialized config:\n%s", serialized)
	}
	if !strings.Contains(serialized, "LUKS_PASSPHRASE='s3cr3t'\"'\"'pass'") {
		t.Errorf("expected properly shell-escaped single quote in LUKS_PASSPHRASE:\n%s", serialized)
	}
	if !strings.Contains(serialized, "KEEP_PARTITIONS=0") {
		t.Errorf("expected KEEP_PARTITIONS=0 by default in serialized config:\n%s", serialized)
	}

	cfg.KeepPartitions = true
	serializedKeep := FormatInstallerConfig(cfg)
	if !strings.Contains(serializedKeep, "KEEP_PARTITIONS=1") {
		t.Errorf("expected KEEP_PARTITIONS=1 when KeepPartitions=true:\n%s", serializedKeep)
	}
}

func TestAutoAssignDiskRolesAndAccelerators(t *testing.T) {
	// Scenario: 2x 32 GB system disks + 2x 1 TB data disks + 1x 64 GB SLOG + 1x 256 GB L2ARC
	disks := []DiskDevice{
		{Name: "sda", Path: "/dev/sda", SizeMB: 32768, SizeGB: 32.0},
		{Name: "sdb", Path: "/dev/sdb", SizeMB: 32768, SizeGB: 32.0},
		{Name: "sdc", Path: "/dev/sdc", SizeMB: 1048576, SizeGB: 1024.0},
		{Name: "sdd", Path: "/dev/sdd", SizeMB: 1048576, SizeGB: 1024.0},
		{Name: "nvme0n1", Path: "/dev/nvme0n1", SizeMB: 65536, SizeGB: 64.0},
		{Name: "nvme1n1", Path: "/dev/nvme1n1", SizeMB: 262144, SizeGB: 256.0},
	}

	tiered := AutoAssignDiskRoles(disks)
	if tiered[0].Role != "system" || tiered[1].Role != "system" {
		t.Fatalf("expected 2x 32GB disks to be auto-assigned 'system', got %s, %s", tiered[0].Role, tiered[1].Role)
	}
	if tiered[2].Role != "zfs-data" || tiered[3].Role != "zfs-data" {
		t.Fatalf("expected 2x 1TB disks to be auto-assigned 'zfs-data', got %s, %s", tiered[2].Role, tiered[3].Role)
	}

	// User assigns nvme0n1 as SLOG and nvme1n1 as L2ARC
	setDiskRole(&tiered[4], "zfs-slog")
	setDiskRole(&tiered[5], "zfs-l2arc")

	cfg := DefaultInstallerConfig()
	cfg.InstallMode = "zbm"
	primaryMB := syncDiskRolesAndConfig(tiered, &cfg)
	if primaryMB != 32768 {
		t.Errorf("expected primaryMB=32768, got %d", primaryMB)
	}
	if strings.Join(cfg.SystemDisks, " ") != "/dev/sda /dev/sdb" {
		t.Errorf("unexpected SystemDisks: %v", cfg.SystemDisks)
	}
	if strings.Join(cfg.ZfsExtraDisks, " ") != "/dev/sdc /dev/sdd" {
		t.Errorf("unexpected ZfsExtraDisks: %v", cfg.ZfsExtraDisks)
	}
	if strings.Join(cfg.ZfsSlogDisks, " ") != "/dev/nvme0n1" {
		t.Errorf("unexpected ZfsSlogDisks: %v", cfg.ZfsSlogDisks)
	}
	if strings.Join(cfg.ZfsL2arcDisks, " ") != "/dev/nvme1n1" {
		t.Errorf("unexpected ZfsL2arcDisks: %v", cfg.ZfsL2arcDisks)
	}

	layout := ComputePartitionLayout(primaryMB, cfg)
	if layout.SlotAMB != 0 || layout.SlotBMB != 0 || layout.DataMB != 0 {
		t.Errorf("expected pure ZBM layout to have zero ext4 slot/data partitions, got %+v", layout)
	}
	if layout.EfiMB != 512 {
		t.Errorf("expected EfiMB=512 in zbm mode, got %d", layout.EfiMB)
	}
	bar := RenderPartitionBar(layout, cfg, 64)
	if !strings.Contains(bar, "ZBM-EFI") || !strings.Contains(bar, "ZFS:zroot") {
		t.Errorf("expected ZBM-EFI and ZFS:zroot in zbm partition bar, got: %s", bar)
	}

	serialized := FormatInstallerConfig(cfg)
	if !strings.Contains(serialized, "ZFS_EXTRA_DISKS='/dev/sdc /dev/sdd'") {
		t.Errorf("missing ZFS_EXTRA_DISKS in serialized config:\n%s", serialized)
	}
	if !strings.Contains(serialized, "ZFS_SLOG_DISKS='/dev/nvme0n1'") {
		t.Errorf("missing ZFS_SLOG_DISKS in serialized config:\n%s", serialized)
	}
	if !strings.Contains(serialized, "ZFS_L2ARC_DISKS='/dev/nvme1n1'") {
		t.Errorf("missing ZFS_L2ARC_DISKS in serialized config:\n%s", serialized)
	}
}

func TestEvaluateHardwareProfile(t *testing.T) {
	// 1. Two homogeneous disks -> auto-evaluated RAID-1 / ZFS Mirror across both disks
	twoDisks := []DiskDevice{
		{Name: "nvme0n1", Path: "/dev/nvme0n1", SizeMB: 131072, SizeGB: 128.0},
		{Name: "nvme1n1", Path: "/dev/nvme1n1", SizeMB: 131072, SizeGB: 128.0},
	}
	cfg := DefaultInstallerConfig()
	_, eval := EvaluateHardwareProfile(twoDisks, &cfg)
	if len(cfg.SystemDisks) != 2 {
		t.Fatalf("expected 2 homogeneous disks to auto-assign as mirrored system disks, got %v", cfg.SystemDisks)
	}
	if !strings.Contains(eval.SystemDiskSummary, "Mirrored") && !strings.Contains(eval.SystemDiskSummary, "RAID-1") {
		t.Errorf("expected SystemDiskSummary to report mirrored/RAID-1, got %s", eval.SystemDiskSummary)
	}
	if cfg.SlotMB != 8192 {
		t.Errorf("expected 128 GiB disk to auto-evaluate SlotMB=8192, got %d", cfg.SlotMB)
	}

	// 2. Three homogeneous disks -> first 2 mirrored as system, 3rd as ZFS data
	threeDisks := []DiskDevice{
		{Name: "sda", Path: "/dev/sda", SizeMB: 65536, SizeGB: 64.0},
		{Name: "sdb", Path: "/dev/sdb", SizeMB: 65536, SizeGB: 64.0},
		{Name: "sdc", Path: "/dev/sdc", SizeMB: 65536, SizeGB: 64.0},
	}
	cfg3 := DefaultInstallerConfig()
	_, eval3 := EvaluateHardwareProfile(threeDisks, &cfg3)
	if len(cfg3.SystemDisks) != 2 || len(cfg3.ZfsExtraDisks) != 1 {
		t.Fatalf("expected 2 system disks + 1 zfs-data disk, got sys=%v zfs=%v", cfg3.SystemDisks, cfg3.ZfsExtraDisks)
	}
	if eval3.ZfsPoolSummary == "" {
		t.Errorf("expected non-empty ZfsPoolSummary")
	}
}

func TestSaveInstallerDiagnosticsBundle(t *testing.T) {
	cfg := DefaultInstallerConfig()
	disks := []DiskDevice{
		{Name: "nvme0n1", Path: "/dev/nvme0n1", SizeMB: 65536, SizeGB: 64.0},
	}
	_, eval := EvaluateHardwareProfile(disks, &cfg)
	rawLines := []string{
		"[PHASE:1/8] Partitioning target disk(s)...",
		"[+] Created GPT partition table on /dev/nvme0n1",
	}

	tmpDir := t.TempDir()
	customOut := tmpDir + "/custom-diag.log"
	savedPaths, err := SaveInstallerDiagnosticsBundle(customOut, cfg, eval, rawLines)
	if err != nil {
		t.Fatalf("expected SaveInstallerDiagnosticsBundle to succeed, got err=%v", err)
	}
	if len(savedPaths) == 0 {
		t.Fatalf("expected at least one saved path")
	}

	bundle := FormatInstallerDiagnosticsBundle(cfg, eval, rawLines)
	if !strings.Contains(bundle, "AXONWALL NEXT-GEN INSTALLER — DIAGNOSTICS & LOG BUNDLE") {
		t.Errorf("expected header in diagnostics bundle")
	}
	if !strings.Contains(bundle, "CAPTURED SERVICE & SYSTEM ERRORS") {
		t.Errorf("expected captured service errors section in diagnostics bundle")
	}
	if !strings.Contains(bundle, "CLOUD-INIT & INTERCEPTED CONSOLE OUTPUT") {
		t.Errorf("expected cloud-init & intercepted console output section in diagnostics bundle")
	}
	if !strings.Contains(bundle, "[PHASE:1/8] Partitioning target disk(s)...") && !strings.Contains(bundle, "INSTALLER EXECUTION LOG") {
		t.Errorf("expected installer execution log section in diagnostics bundle")
	}

	// Verify plaintext http:// log shipping is refused (Audit C10)
	if _, err := ShipInstallerDiagnosticsBundle("http://127.0.0.1:9999/diag", cfg, eval, rawLines); err == nil {
		t.Fatalf("expected ShipInstallerDiagnosticsBundle to refuse plaintext http://")
	}

	// Verify HTTPS log shipping endpoint
	var receivedBody string
	var receivedHost string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		receivedBody = string(b)
		receivedHost = r.Header.Get("X-Axonwall-Hostname")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	origClient := diagnosticsHTTPClient
	diagnosticsHTTPClient = srv.Client()
	t.Cleanup(func() { diagnosticsHTTPClient = origClient })

	res, err := ShipInstallerDiagnosticsBundle(srv.URL, cfg, eval, rawLines)
	if err != nil {
		t.Fatalf("expected ShipInstallerDiagnosticsBundle to succeed via HTTPS, got err=%v", err)
	}
	if !strings.Contains(res, "HTTP POST") {
		t.Errorf("expected HTTP POST confirmation, got %s", res)
	}
	if receivedHost != cfg.Hostname {
		t.Errorf("expected X-Axonwall-Hostname=%s, got %s", cfg.Hostname, receivedHost)
	}
	if !strings.Contains(receivedBody, "CLOUD-INIT & INTERCEPTED CONSOLE OUTPUT") {
		t.Errorf("expected shipped payload to include cloud-init & console section")
	}
}

func TestComputeDefaultZfsArcMaxMB(t *testing.T) {
	cases := []struct {
		ramMB int
		want  int
	}{
		{0, 384},
		{1024, 384},
		{2048, 384},
		{2049, 512},
		{4096, 512},
		{4097, 1024},
		{8192, 1024},
		{16384, 4096},
		{32768, 8192},
		{65536, 16384},
	}
	for _, tc := range cases {
		if got := ComputeDefaultZfsArcMaxMB(tc.ramMB); got != tc.want {
			t.Errorf("ComputeDefaultZfsArcMaxMB(%d) = %d, want %d", tc.ramMB, got, tc.want)
		}
	}
}

func TestEvaluateHardwareProfileK3sStorage(t *testing.T) {
	// 1. 80 GiB (<100 GiB) disk on k3s-storage -> compact 4096 MiB SlotMB (instead of 8192 MiB)
	disks80 := []DiskDevice{
		{Name: "nvme0n1", Path: "/dev/nvme0n1", SizeMB: 81920, SizeGB: 80.0},
	}
	cfg := DefaultInstallerConfig()
	cfg.Edition = "k3s-storage"
	cfg.K3sRole = "server"
	cfg.ZfsArcMaxMB = 2048
	_, eval := EvaluateHardwareProfile(disks80, &cfg)

	if cfg.SlotMB != 4096 {
		t.Errorf("expected k3s-storage on 80 GiB disk to cap SlotMB=4096, got %d", cfg.SlotMB)
	}
	if cfg.ZfsAllocMode != "remainder" {
		t.Errorf("expected ZfsAllocMode='remainder', got %q", cfg.ZfsAllocMode)
	}
	joinedNotes := strings.Join(eval.EvaluationNotes, "\n")
	if !strings.Contains(joinedNotes, "Standalone SQLite Server + OpenEBS ZFS-LocalPV") {
		t.Errorf("expected server K3s role in evaluation notes, got:\n%s", joinedNotes)
	}
	if !strings.Contains(joinedNotes, "2048 MiB") {
		t.Errorf("expected ZFS ARC cap 2048 MiB in evaluation notes, got:\n%s", joinedNotes)
	}

	// 2. Small 24 GiB (<32 GiB) disk in rolling mode on k3s-storage -> compact 4096 MiB SlotMB allowed, agent role
	disks24 := []DiskDevice{
		{Name: "sda", Path: "/dev/sda", SizeMB: 24576, SizeGB: 24.0},
	}
	cfgAgent := DefaultInstallerConfig()
	cfgAgent.Edition = "k3s-storage"
	cfgAgent.InstallMode = "rolling"
	cfgAgent.K3sRole = "agent"
	cfgAgent.ZfsArcMaxMB = 0 // auto
	_, evalAgent := EvaluateHardwareProfile(disks24, &cfgAgent)
	if cfgAgent.SlotMB != 4096 {
		t.Errorf("expected rolling k3s-storage on 24 GiB disk to keep compact SlotMB=4096, got %d", cfgAgent.SlotMB)
	}
	agentNotes := strings.Join(evalAgent.EvaluationNotes, "\n")
	if !strings.Contains(agentNotes, "Cluster Storage Worker Agent") {
		t.Errorf("expected agent K3s role in evaluation notes, got:\n%s", agentNotes)
	}
}

func TestComputePartitionLayoutK3sStorageCompactData(t *testing.T) {
	base := DefaultInstallerConfig()
	base.InstallMode = "ab"
	base.SlotMB = 4096
	base.ZfsAllocMode = "remainder"
	base.LogsEnabled = false

	ngfwCfg := base
	ngfwCfg.Edition = "axonwall"
	ngfwLayout := ComputePartitionLayout(65536, ngfwCfg)

	vaultCfg := base
	vaultCfg.Edition = "vault"
	vaultLayout := ComputePartitionLayout(65536, vaultCfg)

	k3sCfg := base
	k3sCfg.Edition = "k3s-storage"
	k3sLayout := ComputePartitionLayout(65536, k3sCfg)

	if ngfwLayout.DataMB != 8192 || vaultLayout.DataMB != 8192 {
		t.Fatalf("expected axonwall/vault DataMB=8192, got %d / %d", ngfwLayout.DataMB, vaultLayout.DataMB)
	}
	if k3sLayout.DataMB != 4096 {
		t.Fatalf("expected k3s-storage compact DataMB=4096, got %d", k3sLayout.DataMB)
	}
	if k3sLayout.ZfsMB != ngfwLayout.ZfsMB+4096 {
		t.Errorf("expected k3s-storage ZfsMB (%d) to gain +4096 MiB over axonwall ZfsMB (%d)", k3sLayout.ZfsMB, ngfwLayout.ZfsMB)
	}
}

func TestFormatInstallerConfigK3sFieldsAndCycleEdition(t *testing.T) {
	cfg := DefaultInstallerConfig()
	cfg.Edition = "axonwall"
	cfg.Hostname = "axonwall"

	cycleEdition(&cfg)
	if cfg.Edition != "minimal" || cfg.Hostname != "axonwall-minimal" {
		t.Fatalf("after 1st cycleEdition: got edition=%q hostname=%q", cfg.Edition, cfg.Hostname)
	}
	cycleEdition(&cfg)
	if cfg.Edition != "vault" || cfg.Hostname != "axonwall-vault" {
		t.Fatalf("after 2nd cycleEdition: got edition=%q hostname=%q", cfg.Edition, cfg.Hostname)
	}
	cycleEdition(&cfg)
	if cfg.Edition != "beaver" || cfg.Hostname != "axonwall-beaver" {
		t.Fatalf("after 3rd cycleEdition: got edition=%q hostname=%q", cfg.Edition, cfg.Hostname)
	}
	if len(cfg.StarterPacks) != 1 || cfg.StarterPacks[0] != "beaver-log-server" {
		t.Fatalf("beaver edition should seed beaver-log-server pack, got %v", cfg.StarterPacks)
	}
	if serialized := FormatInstallerConfig(cfg); !strings.Contains(serialized, "INSTALL_STARTER_PACKS='beaver-log-server'") {
		t.Fatalf("beaver serialize should emit starter pack:\n%s", serialized)
	}
	cycleEdition(&cfg)
	if cfg.Edition != "k3s-storage" || cfg.Hostname != "axonwall-storage" {
		t.Fatalf("after 4th cycleEdition: got edition=%q hostname=%q", cfg.Edition, cfg.Hostname)
	}
	cycleEdition(&cfg)
	if cfg.Edition != "edge-uki" || cfg.Hostname != "axonwall-edge" || cfg.InstallMode != "uki-compact" {
		t.Fatalf("after 5th cycleEdition: got edition=%q hostname=%q mode=%q", cfg.Edition, cfg.Hostname, cfg.InstallMode)
	}
	cycleEdition(&cfg)
	if cfg.Edition != "axonwall" || cfg.Hostname != "axonwall" || cfg.InstallMode != "ab" {
		t.Fatalf("after 6th cycleEdition: got edition=%q hostname=%q mode=%q", cfg.Edition, cfg.Hostname, cfg.InstallMode)
	}

	// Custom hostname should be preserved across edition cycling
	cfg.Hostname = "edge-node-01"
	cycleEdition(&cfg)
	if cfg.Hostname != "edge-node-01" {
		t.Errorf("expected custom hostname to be preserved, got %q", cfg.Hostname)
	}

	cfg.Edition = "minimal"
	cfg.Hostname = "axonwall-minimal"
	minSerialized := FormatInstallerConfig(cfg)
	if !strings.Contains(minSerialized, "INSTALL_EDITION='minimal'") {
		t.Errorf("expected INSTALL_EDITION='minimal' in:\n%s", minSerialized)
	}
	if !strings.Contains(minSerialized, "HOSTNAME_OVERRIDE='axonwall-minimal'") {
		t.Errorf("expected HOSTNAME_OVERRIDE='axonwall-minimal' in:\n%s", minSerialized)
	}

	// Default empty K3sRole should serialize as 'server'
	cfg.Edition = "k3s-storage"
	cfg.K3sRole = ""
	defaultSerialized := FormatInstallerConfig(cfg)
	if !strings.Contains(defaultSerialized, "K3S_ROLE='server'") {
		t.Errorf("expected default K3S_ROLE='server' in:\n%s", defaultSerialized)
	}

	cfg.K3sRole = "agent"
	cfg.K3sServerURL = "https://10.0.0.1:6443"
	cfg.K3sJoinToken = "K10tok'quote::server:abcd"
	cfg.ZfsArcMaxMB = 1536
	agentSerialized := FormatInstallerConfig(cfg)
	for _, want := range []string{
		"INSTALL_EDITION='k3s-storage'",
		"K3S_ROLE='agent'",
		"K3S_SERVER_URL='https://10.0.0.1:6443'",
		"K3S_JOIN_TOKEN='K10tok'\"'\"'quote::server:abcd'",
		"ZFS_ARC_MAX_MB=1536",
	} {
		if !strings.Contains(agentSerialized, want) {
			t.Errorf("missing %s in serialized config:\n%s", want, agentSerialized)
		}
	}
}

func TestFormatInstallerConfigStarterPacksSerializationAndReset(t *testing.T) {
	cfg := DefaultInstallerConfig()
	cfg.Edition = "axonwall"
	cfg.StarterPacks = []string{"operator-diagnostics", "enterprise-ngfw", "unknown-pack", "enterprise-ngfw"}

	serialized := FormatInstallerConfig(cfg)
	wantLine := "INSTALL_STARTER_PACKS='enterprise-ngfw,operator-diagnostics'"
	if !strings.Contains(serialized, wantLine) {
		t.Fatalf("expected %q in serialized config:\n%s", wantLine, serialized)
	}

	// Empty StarterPacks omits INSTALL_STARTER_PACKS
	emptyCfg := DefaultInstallerConfig()
	emptyCfg.Edition = "axonwall"
	if out := FormatInstallerConfig(emptyCfg); strings.Contains(out, "INSTALL_STARTER_PACKS=") {
		t.Errorf("expected empty StarterPacks to omit INSTALL_STARTER_PACKS, got:\n%s", out)
	}

	// Cycling edition away from axonwall clears StarterPacks, and minimal omits INSTALL_STARTER_PACKS
	cycleEdition(&cfg)
	if cfg.Edition != "minimal" {
		t.Fatalf("expected minimal after cycleEdition, got %q", cfg.Edition)
	}
	if len(cfg.StarterPacks) != 0 {
		t.Errorf("expected StarterPacks cleared after leaving axonwall edition, got %v", cfg.StarterPacks)
	}
	cfg.StarterPacks = []string{"enterprise-ngfw"}
	if minOut := FormatInstallerConfig(cfg); strings.Contains(minOut, "INSTALL_STARTER_PACKS=") {
		t.Errorf("minimal edition must not emit INSTALL_STARTER_PACKS, got:\n%s", minOut)
	}
}

func TestFormatInstallerDiagnosticsBundleRedactsK3sJoinToken(t *testing.T) {
	cfg := DefaultInstallerConfig()
	cfg.Edition = "k3s-storage"
	cfg.K3sRole = "agent"
	cfg.K3sServerURL = "https://10.0.0.1:6443"
	secretToken := "K10998877665544332211secretjointoken::server:deadbeef"
	secretAdmin := "SuperSecretAdminPw!42"
	secretLuks := "SuperSecretLuksPw!99"
	cfg.K3sJoinToken = secretToken
	cfg.AdminPassword = secretAdmin
	cfg.LuksEnabled = true
	cfg.LuksPassphrase = secretLuks

	disks := []DiskDevice{
		{Name: "nvme0n1", Path: "/dev/nvme0n1", SizeMB: 65536, SizeGB: 64.0},
	}
	_, eval := EvaluateHardwareProfile(disks, &cfg)
	rawLines := []string{
		"[PHASE:4/8] Configuring K3s agent join with token " + secretToken,
		"K3S_JOIN_TOKEN='" + secretToken + "'",
	}

	bundle := FormatInstallerDiagnosticsBundle(cfg, eval, rawLines)
	for _, secret := range []string{secretToken, secretAdmin, secretLuks} {
		if strings.Contains(bundle, secret) {
			t.Fatalf("diagnostics bundle leaked plaintext secret %q:\n%s", secret, bundle)
		}
	}
	if !strings.Contains(bundle, "JoinToken=[REDACTED]") {
		t.Errorf("expected 'JoinToken=[REDACTED]' in diagnostics bundle:\n%s", bundle)
	}
	if !strings.Contains(bundle, "K3S_JOIN_TOKEN='[REDACTED]'") {
		t.Errorf("expected redacted K3S_JOIN_TOKEN in diagnostics bundle:\n%s", bundle)
	}
}

func TestClassifyDiskContent(t *testing.T) {
	tests := []struct {
		name            string
		input           DiskProbeInput
		wantKind        DiskContentKind
		wantSummarySubs []string
	}{
		{
			name:            "Completely empty disk",
			input:           DiskProbeInput{DiskPath: "/dev/nvme0n1"},
			wantKind:        DiskContentEmpty,
			wantSummarySubs: []string{"Empty Disk"},
		},
		{
			name: "Axonwall Dual-Root A/B",
			input: DiskProbeInput{
				DiskPath: "/dev/vda",
				PTType:   "gpt",
				Partitions: []PartitionProbe{
					{Name: "vda2", Path: "/dev/vda2", FSType: "vfat", Label: "AXON_EFI", PartLabel: "ESP"},
					{Name: "vda3", Path: "/dev/vda3", FSType: "ext4", Label: "axon_root_a", PartLabel: "axon_root_a"},
					{Name: "vda4", Path: "/dev/vda4", FSType: "ext4", Label: "axon_root_b", PartLabel: "axon_root_b"},
					{Name: "vda5", Path: "/dev/vda5", FSType: "ext4", Label: "axon_data", PartLabel: "axon_data"},
				},
			},
			wantKind:        DiskContentAxonwall,
			wantSummarySubs: []string{"Axonwall Installation", "Dual-Root A/B"},
		},
		{
			name: "Axonwall Dual-Root A/B RAID-1 + LUKS2",
			input: DiskProbeInput{
				DiskPath: "/dev/nvme0n1",
				PTType:   "gpt",
				Partitions: []PartitionProbe{
					{Name: "nvme0n1p2", Path: "/dev/nvme0n1p2", FSType: "vfat", Label: "AXON_EFI"},
					{Name: "nvme0n1p3", Path: "/dev/nvme0n1p3", FSType: "linux_raid_member", Label: "axon_root_a_1", PartLabel: "axon_root_a"},
					{Name: "nvme0n1p4", Path: "/dev/nvme0n1p4", FSType: "linux_raid_member", PartLabel: "axon_root_b"},
					{Name: "nvme0n1p5", Path: "/dev/nvme0n1p5", FSType: "crypto_luks", Label: "axon_crypt_data", PartLabel: "axon_data"},
				},
			},
			wantKind:        DiskContentAxonwall,
			wantSummarySubs: []string{"Axonwall Installation", "Dual-Root A/B", "RAID-1", "LUKS2"},
		},
		{
			name: "Axonwall ZFSBootMenu",
			input: DiskProbeInput{
				DiskPath: "/dev/sda",
				PTType:   "gpt",
				Partitions: []PartitionProbe{
					{Name: "sda1", Path: "/dev/sda1", FSType: "vfat", Label: "AXON_EFI", PartLabel: "ZBM_ESP"},
					{Name: "sda2", Path: "/dev/sda2", FSType: "zfs_member", Label: "zroot", PartLabel: "axon_zfs_1"},
				},
			},
			wantKind:        DiskContentAxonwall,
			wantSummarySubs: []string{"Axonwall Installation", "ZFSBootMenu Root-on-ZFS"},
		},
		{
			name: "Axonwall Rolling",
			input: DiskProbeInput{
				DiskPath: "/dev/sda",
				PTType:   "gpt",
				Partitions: []PartitionProbe{
					{Name: "sda2", Path: "/dev/sda2", FSType: "vfat", Label: "AXON_EFI"},
					{Name: "sda3", Path: "/dev/sda3", FSType: "ext4", Label: "axon_root", PartLabel: "axon_root"},
				},
			},
			wantKind:        DiskContentAxonwall,
			wantSummarySubs: []string{"Axonwall Installation", "Rolling Single-Root"},
		},
		{
			name: "Windows OS NTFS + MSR",
			input: DiskProbeInput{
				DiskPath: "/dev/nvme0n1",
				PTType:   "gpt",
				Partitions: []PartitionProbe{
					{Name: "nvme0n1p1", Path: "/dev/nvme0n1p1", FSType: "vfat", PartType: "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"},
					{Name: "nvme0n1p2", Path: "/dev/nvme0n1p2", PartType: "e3c9e316-0b5c-4db8-817d-f92df00215ae"},
					{Name: "nvme0n1p3", Path: "/dev/nvme0n1p3", FSType: "ntfs", Label: "Windows"},
				},
			},
			wantKind:        DiskContentOtherOS,
			wantSummarySubs: []string{"Windows OS"},
		},
		{
			name: "Linux OS ESP + LVM2",
			input: DiskProbeInput{
				DiskPath: "/dev/sda",
				PTType:   "gpt",
				Partitions: []PartitionProbe{
					{Name: "sda1", Path: "/dev/sda1", FSType: "vfat", PartType: "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"},
					{Name: "sda2", Path: "/dev/sda2", FSType: "ext4", Label: "boot"},
					{Name: "sda3", Path: "/dev/sda3", FSType: "LVM2_member"},
				},
			},
			wantKind:        DiskContentOtherOS,
			wantSummarySubs: []string{"Linux OS Installation"},
		},
		{
			name: "FreeBSD / TrueNAS OS",
			input: DiskProbeInput{
				DiskPath: "/dev/sdb",
				PTType:   "gpt",
				Partitions: []PartitionProbe{
					{Name: "sdb1", Path: "/dev/sdb1", FSType: "vfat", PartLabel: "efibsd"},
					{Name: "sdb2", Path: "/dev/sdb2", FSType: "zfs_member", Label: "boot-pool"},
				},
			},
			wantKind:        DiskContentOtherOS,
			wantSummarySubs: []string{"BSD / TrueNAS OS"},
		},
		{
			name: "Non-Axonwall ZFS Root OS (Proxmox rpool)",
			input: DiskProbeInput{
				DiskPath: "/dev/nvme1n1",
				PTType:   "gpt",
				Partitions: []PartitionProbe{
					{Name: "nvme1n1p2", Path: "/dev/nvme1n1p2", FSType: "vfat"},
					{Name: "nvme1n1p3", Path: "/dev/nvme1n1p3", FSType: "zfs_member", Label: "rpool"},
				},
			},
			wantKind:        DiskContentOtherOS,
			wantSummarySubs: []string{"ZFS Root OS (rpool)"},
		},
		{
			name: "Standalone ZFS Data Pool tank",
			input: DiskProbeInput{
				DiskPath: "/dev/sdc",
				PTType:   "gpt",
				Partitions: []PartitionProbe{
					{Name: "sdc1", Path: "/dev/sdc1", FSType: "zfs_member", Label: "tank"},
				},
			},
			wantKind:        DiskContentData,
			wantSummarySubs: []string{"Existing ZFS Pool (tank)"},
		},
		{
			name: "Non-empty raw partitioned data disk",
			input: DiskProbeInput{
				DiskPath: "/dev/sdd",
				PTType:   "gpt",
				Partitions: []PartitionProbe{
					{Name: "sdd1", Path: "/dev/sdd1", FSType: "xfs", Label: "backups"},
				},
			},
			wantKind:        DiskContentData,
			wantSummarySubs: []string{"Existing Partitions", "xfs"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			kind, summary, _ := ClassifyDiskContent(tc.input)
			if kind != tc.wantKind {
				t.Fatalf("ClassifyDiskContent() kind = %q; want %q (summary=%q)", kind, tc.wantKind, summary)
			}
			for _, sub := range tc.wantSummarySubs {
				if !strings.Contains(summary, sub) {
					t.Errorf("summary %q missing expected substring %q", summary, sub)
				}
			}
		})
	}
}

func TestInspectRawDiskHeader(t *testing.T) {
	// 1. All-zero buffer -> empty
	zeroBuf := make([]byte, 32768)
	zeroRes := inspectRawDiskHeader("/dev/vda", zeroBuf)
	if zeroRes.PTType != "" || zeroRes.HasBootSector || len(zeroRes.Partitions) != 0 {
		t.Fatalf("expected clean empty result for zero buffer, got %+v", zeroRes)
	}

	// 2. MBR buffer with Linux partition 0x83
	mbrBuf := make([]byte, 32768)
	mbrBuf[446+4] = 0x83
	mbrBuf[510] = 0x55
	mbrBuf[511] = 0xAA
	mbrRes := inspectRawDiskHeader("/dev/sda", mbrBuf)
	if mbrRes.PTType != "dos" || len(mbrRes.Partitions) != 1 || mbrRes.Partitions[0].PartType != "0x83" {
		t.Fatalf("unexpected MBR parse result: %+v", mbrRes)
	}

	// 3. GPT buffer at LBA 1 + 2 partition entries at LBA 2
	gptBuf := make([]byte, 32768)
	copy(gptBuf[512:520], "EFI PART")
	binary.LittleEndian.PutUint64(gptBuf[512+72:512+80], 2)   // partEntryLBA
	binary.LittleEndian.PutUint32(gptBuf[512+80:512+84], 128) // numEntries
	binary.LittleEndian.PutUint32(gptBuf[512+84:512+88], 128) // entrySize

	writeGPTEntry := func(idx int, guidMixed [16]byte, label string) {
		off := 1024 + idx*128
		copy(gptBuf[off:off+16], guidMixed[:])
		units := utf16.Encode([]rune(label))
		for i, u := range units {
			if i >= 36 {
				break
			}
			binary.LittleEndian.PutUint16(gptBuf[off+56+i*2:off+58+i*2], u)
		}
	}

	// ESP GUID c12a7328-f81f-11d2-ba4b-00a0c93ec93b in mixed-endian bytes
	espGUID := [16]byte{0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b}
	// Linux FS GUID 0fc63daf-8483-4772-8e79-3d69d8477de4
	linuxGUID := [16]byte{0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47, 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d, 0xe4}
	writeGPTEntry(0, espGUID, "ESP")
	writeGPTEntry(1, linuxGUID, "axon_root_a")

	gptRes := inspectRawDiskHeader("/dev/nvme0n1", gptBuf)
	if gptRes.PTType != "gpt" || len(gptRes.Partitions) != 2 {
		t.Fatalf("expected GPT with 2 partitions, got %+v", gptRes)
	}
	if gptRes.Partitions[0].PartType != "c12a7328-f81f-11d2-ba4b-00a0c93ec93b" || gptRes.Partitions[0].Path != "/dev/nvme0n1p1" {
		t.Errorf("unexpected GPT partition 0: %+v", gptRes.Partitions[0])
	}
	if gptRes.Partitions[1].PartLabel != "axon_root_a" || gptRes.Partitions[1].Path != "/dev/nvme0n1p2" {
		t.Errorf("unexpected GPT partition 1: %+v", gptRes.Partitions[1])
	}
}

func TestConfirmTargetDiskOverwrite(t *testing.T) {
	cfg := DefaultInstallerConfig()
	cfg.SystemDisks = []string{"/dev/vda"}

	// Empty disk requires no extra prompt even if input reader is empty
	emptyDisks := []DiskDevice{
		{Name: "vda", Path: "/dev/vda", SizeGB: 32, ContentKind: DiskContentEmpty, ContentSummary: "Empty Disk"},
	}
	var out bytes.Buffer
	if !confirmTargetDiskOverwrite(emptyDisks, cfg, bufio.NewReader(strings.NewReader("")), &out) {
		t.Fatalf("expected empty disk to auto-pass overwrite confirmation")
	}

	// Existing Axonwall disk should surface Axonwall warning and require literal "yes"
	axonDisks := []DiskDevice{
		{
			Name:           "vda",
			Path:           "/dev/vda",
			SizeGB:         32,
			ContentKind:    DiskContentAxonwall,
			ContentSummary: "Axonwall Installation (Dual-Root A/B)",
			ContentDetails: []string{`vda3: ext4 label="axon_root_a"`},
		},
	}
	for _, reject := range []string{"\n", "n\n", "y\n", "no\n"} {
		out.Reset()
		if confirmTargetDiskOverwrite(axonDisks, cfg, bufio.NewReader(strings.NewReader(reject)), &out) {
			t.Errorf("expected input %q to reject overwrite", reject)
		}
		if !strings.Contains(out.String(), "EXISTING AXONWALL INSTALLATION DETECTED") {
			t.Errorf("expected Axonwall detection banner in output:\n%s", out.String())
		}
	}
	for _, accept := range []string{"yes\n", "YES\n"} {
		out.Reset()
		if !confirmTargetDiskOverwrite(axonDisks, cfg, bufio.NewReader(strings.NewReader(accept)), &out) {
			t.Errorf("expected input %q to accept overwrite", accept)
		}
	}

	// Existing other OS disk should surface OS warning and require literal "yes"
	winDisks := []DiskDevice{
		{
			Name:           "vda",
			Path:           "/dev/vda",
			SizeGB:         128,
			ContentKind:    DiskContentOtherOS,
			ContentSummary: "Windows OS (NTFS/Boot)",
		},
	}
	out.Reset()
	if confirmTargetDiskOverwrite(winDisks, cfg, bufio.NewReader(strings.NewReader("n\n")), &out) {
		t.Errorf("expected 'n' to reject Windows overwrite")
	}
	if !strings.Contains(out.String(), "EXISTING OPERATING SYSTEM DETECTED") || !strings.Contains(out.String(), "Windows OS") {
		t.Errorf("expected Windows OS warning in output:\n%s", out.String())
	}

	// Non-empty data disk should surface non-empty warning and accept "yes"
	dataDisks := []DiskDevice{
		{
			Name:           "vda",
			Path:           "/dev/vda",
			SizeGB:         256,
			ContentKind:    DiskContentData,
			ContentSummary: "Existing ZFS Pool (tank)",
		},
	}
	out.Reset()
	if !confirmTargetDiskOverwrite(dataDisks, cfg, bufio.NewReader(strings.NewReader("yes\n")), &out) {
		t.Errorf("expected 'yes' to confirm data disk overwrite")
	}
	if !strings.Contains(out.String(), "NOT EMPTY") {
		t.Errorf("expected non-empty disk warning in output:\n%s", out.String())
	}
}

func TestConfirmReinstallFromInstalledSystem(t *testing.T) {
	var out bytes.Buffer
	for _, reject := range []string{"\n", "n\n", "y\n"} {
		out.Reset()
		if confirmReinstallFromInstalledSystem(bufio.NewReader(strings.NewReader(reject)), &out) {
			t.Errorf("expected %q to cancel installer entry from installed system", reject)
		}
		if !strings.Contains(out.String(), "ACTIVE AXONWALL INSTALLATION") {
			t.Errorf("expected active installation warning in output:\n%s", out.String())
		}
	}
	for _, accept := range []string{"yes\n", "YES\n"} {
		out.Reset()
		if !confirmReinstallFromInstalledSystem(bufio.NewReader(strings.NewReader(accept)), &out) {
			t.Errorf("expected %q to allow installer entry", accept)
		}
	}
}

func TestDetectInstallerOSFamilyAndConsoleTTYGuard(t *testing.T) {
	if got := DetectInstallerOSFamily("ID=omarchy\nID_LIKE=arch\nPRETTY_NAME=\"Omarchy 4.5.0\"\n"); got != "arch" {
		t.Errorf("Omarchy os-release = %q, want arch", got)
	}
	if got := DetectInstallerOSFamily("ID=arch\n"); got != "arch" {
		t.Errorf("Arch os-release = %q, want arch", got)
	}
	if got := DetectInstallerOSFamily("ID=alpine\n"); got != "alpine" {
		t.Errorf("Alpine os-release = %q, want alpine", got)
	}
	if got := DetectInstallerOSFamily("ID=debian\n"); got != "debian" {
		t.Errorf("Debian os-release = %q, want debian", got)
	}

	if !isPhysicalConsoleTTYPath("/dev/tty1") || !isPhysicalConsoleTTYPath("/dev/ttyS0") || !isPhysicalConsoleTTYPath("/dev/console") {
		t.Errorf("expected physical console TTY paths to return true")
	}
	if isPhysicalConsoleTTYPath("/dev/pts/0") || isPhysicalConsoleTTYPath("/dev/null") || isPhysicalConsoleTTYPath("") {
		t.Errorf("expected pts/non-physical paths to return false")
	}
}

func TestSummarizeTargetDiskWarningsFallbackUnsyncedPrimary(t *testing.T) {
	disks := []DiskDevice{
		{
			Path:           "/dev/nvme0n1",
			SizeGB:         512,
			SystemDisk:     true,
			ContentKind:    DiskContentOtherOS,
			ContentSummary: "Arch Linux / Omarchy",
		},
	}
	cfg := DefaultInstallerConfig() // SystemDisks not yet synced
	hasNonEmpty, hasAxonwall, hasOtherOS, warnings := SummarizeTargetDiskWarnings(disks, cfg)
	if !hasNonEmpty || hasAxonwall || !hasOtherOS || len(warnings) != 1 {
		t.Fatalf("unexpected summary for unsynced primary disk: nonEmpty=%v axonwall=%v otherOS=%v warnings=%v",
			hasNonEmpty, hasAxonwall, hasOtherOS, warnings)
	}
	var out bytes.Buffer
	if confirmTargetDiskOverwrite(disks, cfg, bufio.NewReader(strings.NewReader("n\n")), &out) {
		t.Fatal("expected unsynced primary disk with other OS to require explicit 'yes'")
	}
	if !strings.Contains(out.String(), "/dev/nvme0n1") {
		t.Fatalf("expected warning output to name /dev/nvme0n1, got:\n%s", out.String())
	}

	axonDisks := []DiskDevice{
		{
			Path:           "/dev/sda",
			SizeGB:         128,
			ContentKind:    DiskContentAxonwall,
			ContentSummary: "Axonwall OS v0.11.67",
		},
	}
	if confirmTargetDiskOverwrite(axonDisks, cfg, bufio.NewReader(strings.NewReader("\n")), &out) {
		t.Fatal("expected single unassigned disk with existing Axonwall install to prompt warning")
	}
}

func TestIsDiskBusyOrHeld(t *testing.T) {
	sysRoot := t.TempDir()
	// Holder on partition directory /sys/block/nvme0n1/nvme0n1p3/holders/dm-0
	holderDir := filepath.Join(sysRoot, "nvme0n1", "nvme0n1p3", "holders")
	if err := os.MkdirAll(holderDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(holderDir, "dm-0"), []byte{}, 0644); err != nil {
		t.Fatal(err)
	}
	if !isDiskBusyOrHeld("/dev/nvme0n1", "nvme0n1", "", "", "", sysRoot) {
		t.Fatalf("expected disk with held partition to be reported busy")
	}

	// Empty holders directory -> not busy
	freeDir := filepath.Join(sysRoot, "sda", "holders")
	if err := os.MkdirAll(freeDir, 0755); err != nil {
		t.Fatal(err)
	}
	if isDiskBusyOrHeld("/dev/sda", "sda", "", "Filename\tType\tSize\n", "", sysRoot) {
		t.Fatalf("expected idle disk without swaps/mounts/holders/zpool to be false")
	}

	// Active swap or zpool status -P match
	swaps := "Filename\tType\tSize\n/dev/sda2 partition 1048572 0 -2\n"
	if !isDiskBusyOrHeld("/dev/sda", "sda", "", swaps, "", sysRoot) {
		t.Fatalf("expected disk with active swap partition to be reported busy")
	}
	zpoolOut := "  pool: tank\n state: ONLINE\nconfig:\n\tNAME        STATE\n\t/dev/sdb1   ONLINE\n"
	if !isDiskBusyOrHeld("/dev/sdb", "sdb", "", "", zpoolOut, sysRoot) {
		t.Fatalf("expected disk in active zpool status -P to be reported busy")
	}
}

func TestInspectRawDiskHeaderZfsAndUdevDecode(t *testing.T) {
	zfsBuf := make([]byte, 262144)
	binary.LittleEndian.PutUint64(zfsBuf[0x20000:0x20008], 0x00bab10c)
	zfsRes := inspectRawDiskHeader("/dev/nvme1n1", zfsBuf)
	if zfsRes.WholeFSType != "zfs_member" {
		t.Fatalf("expected WholeFSType=zfs_member for ZFS uberblock, got %+v", zfsRes)
	}

	if got := decodeUdevEscapedLabel(`Backup\x20Pool\x2f1`); got != "Backup Pool/1" {
		t.Fatalf("decodeUdevEscapedLabel ASCII escapes = %q, want %q", got, "Backup Pool/1")
	}
	if got := decodeUdevEscapedLabel(`Caf\xc3\xa9`); got != "Café" {
		t.Fatalf("decodeUdevEscapedLabel UTF-8 escape = %q, want %q", got, "Café")
	}
}

func TestComputePartitionLayoutZbmNoLogsStealing(t *testing.T) {
	cfg := DefaultInstallerConfig()
	cfg.InstallMode = "zbm"
	cfg.LogsEnabled = true
	cfg.LogsGB = 8
	layout := ComputePartitionLayout(65536, cfg)
	if layout.LogsMB != 0 {
		t.Fatalf("expected ZBM layout.LogsMB=0 even with LogsEnabled=true, got %d", layout.LogsMB)
	}
	wantZfsMB := 65536 - layout.EfiMB - 16
	if layout.ZfsMB != wantZfsMB {
		t.Fatalf("expected ZBM layout.ZfsMB=%d (no logsMB deducted), got %d", wantZfsMB, layout.ZfsMB)
	}
}

func TestBtrfsSnapperLayoutBarConfigAndEval(t *testing.T) {
	// 1. Single-disk Btrfs + Snapper without LUKS2
	cfg := DefaultInstallerConfig()
	cfg.InstallMode = "btrfs"
	cfg.LuksEnabled = false
	cfg.LogsEnabled = true // Btrfs uses @var_log subvolume, must not steal separate LogsMB
	layout := ComputePartitionLayout(65536, cfg)
	if layout.EfiMB != 512 {
		t.Fatalf("expected btrfs EfiMB=512, got %d", layout.EfiMB)
	}
	if layout.SlotAMB != 0 || layout.SlotBMB != 0 || layout.LogsMB != 0 || layout.ZfsMB != 0 {
		t.Fatalf("expected btrfs layout slots/logs/zfs to be 0, got %+v", layout)
	}
	if layout.DataMB != 0 {
		t.Fatalf("expected btrfs DataMB=0 without LUKS2, got %d", layout.DataMB)
	}
	wantBtrfs := 65536 - 512 - 16
	if layout.BtrfsMB != wantBtrfs {
		t.Fatalf("expected BtrfsMB=%d, got %d", wantBtrfs, layout.BtrfsMB)
	}
	bar := RenderPartitionBar(layout, cfg, 64)
	if !strings.Contains(bar, "Btrfs:@+Snapper") {
		t.Fatalf("expected Btrfs:@+Snapper in partition bar, got: %s", bar)
	}
	serialized := FormatInstallerConfig(cfg)
	if !strings.Contains(serialized, "INSTALL_MODE='btrfs'") {
		t.Fatalf("expected INSTALL_MODE='btrfs' in serialized config:\n%s", serialized)
	}
	if err := ValidatePartitionLayoutFit(65536, cfg); err != nil {
		t.Fatalf("expected 64GiB btrfs layout to fit cleanly, got: %v", err)
	}
	if err := ValidatePartitionLayoutFit(4096, cfg); err == nil {
		t.Fatalf("expected 4GiB btrfs layout to fail fit validation")
	}

	// 2. Two-disk Btrfs + Snapper with LUKS2 + dedicated extra ZFS disk
	twoDisks := []DiskDevice{
		{Name: "nvme0n1", Path: "/dev/nvme0n1", SizeMB: 65536, SizeGB: 64.0},
		{Name: "nvme1n1", Path: "/dev/nvme1n1", SizeMB: 65536, SizeGB: 64.0},
		{Name: "sda", Path: "/dev/sda", SizeMB: 1048576, SizeGB: 1024.0},
	}
	cfg2 := DefaultInstallerConfig()
	cfg2.InstallMode = "btrfs"
	cfg2.LuksEnabled = true
	_, eval2 := EvaluateHardwareProfile(twoDisks, &cfg2)
	if cfg2.SlotMB != 0 {
		t.Fatalf("expected SlotMB=0 in btrfs mode, got %d", cfg2.SlotMB)
	}
	if !strings.Contains(eval2.SystemDiskSummary, "Btrfs RAID-1") {
		t.Fatalf("expected Btrfs RAID-1 in SystemDiskSummary, got %q", eval2.SystemDiskSummary)
	}
	if !strings.Contains(eval2.ZfsPoolSummary, "tank") {
		t.Fatalf("expected dedicated tank ZfsPoolSummary with 3rd disk, got %q", eval2.ZfsPoolSummary)
	}
	layoutLuks := ComputePartitionLayout(65536, cfg2)
	if layoutLuks.DataMB != 4096 || layoutLuks.BtrfsMB != (65536-512-16-4096) {
		t.Fatalf("unexpected btrfs LUKS2 layout: %+v", layoutLuks)
	}
}

func TestClassifyDiskContentBtrfsSnapper(t *testing.T) {
	kind, summary, _ := ClassifyDiskContent(DiskProbeInput{
		DiskPath: "/dev/nvme0n1",
		PTType:   "gpt",
		Partitions: []PartitionProbe{
			{Name: "nvme0n1p2", Path: "/dev/nvme0n1p2", FSType: "vfat", Label: "AXON_EFI"},
			{Name: "nvme0n1p3", Path: "/dev/nvme0n1p3", FSType: "btrfs", Label: "axon_btrfs", PartLabel: "axon_btrfs_1"},
		},
	})
	if kind != DiskContentAxonwall {
		t.Fatalf("expected DiskContentAxonwall for axon_btrfs_1, got %v", kind)
	}
	if !strings.Contains(summary, "Btrfs + Snapper Root") {
		t.Fatalf("expected summary to mention Btrfs + Snapper Root, got %q", summary)
	}
}

func TestRefreshHardwareEvalK3sStorageSecondaryDisksToTank(t *testing.T) {
	// Two homogeneous disks start as mirrored system disks under axonwall edition.
	twoDisks := []DiskDevice{
		{Name: "nvme0n1", Path: "/dev/nvme0n1", SizeMB: 131072, SizeGB: 128.0},
		{Name: "nvme1n1", Path: "/dev/nvme1n1", SizeMB: 131072, SizeGB: 128.0},
	}
	cfg := DefaultInstallerConfig()
	disks, _ := EvaluateHardwareProfile(twoDisks, &cfg)
	if len(cfg.SystemDisks) != 2 || len(cfg.ZfsExtraDisks) != 0 {
		t.Fatalf("expected axonwall baseline 2 system disks / 0 tank disks, got sys=%v zfs=%v", cfg.SystemDisks, cfg.ZfsExtraDisks)
	}

	// Switching to k3s-storage and refreshing eval auto-assigns secondary disk(s) to tank so root stays free.
	cfg.Edition = "k3s-storage"
	eval := RefreshHardwareEval(disks, &cfg)
	if strings.Join(cfg.SystemDisks, " ") != "/dev/nvme0n1" {
		t.Fatalf("expected SystemDisks=[/dev/nvme0n1], got %v", cfg.SystemDisks)
	}
	if strings.Join(cfg.ZfsExtraDisks, " ") != "/dev/nvme1n1" {
		t.Fatalf("expected ZfsExtraDisks=[/dev/nvme1n1], got %v", cfg.ZfsExtraDisks)
	}
	if cfg.ZfsAllocMode != "none" {
		t.Fatalf("expected ZfsAllocMode='none' so root stays free, got %q", cfg.ZfsAllocMode)
	}
	if !strings.Contains(eval.ZfsPoolSummary, "tank") {
		t.Fatalf("expected ZfsPoolSummary to reference tank, got %q", eval.ZfsPoolSummary)
	}

	// Manual override in Step 2 (customDiskRoles=true) must be preserved.
	setDiskRole(&disks[1], "system")
	cfg.customDiskRoles = true
	RefreshHardwareEval(disks, &cfg)
	if len(cfg.SystemDisks) != 2 || len(cfg.ZfsExtraDisks) != 0 {
		t.Fatalf("expected customDiskRoles to preserve manual 2-disk mirror, got sys=%v zfs=%v", cfg.SystemDisks, cfg.ZfsExtraDisks)
	}
}

func TestFormatInstallerConfigK3sPairBundlePath(t *testing.T) {
	cfg := DefaultInstallerConfig()
	cfg.Edition = "k3s-storage"
	cfg.K3sRole = "agent"
	cfg.K3sServerURL = "https://10.10.20.1:6443"
	cfg.K3sJoinToken = "K10secret::server:abc"
	cfg.K3sPairServer = "10.10.20.1:2966"
	cfg.K3sPairBundlePath = "/run/eluvixos/k3s-pair-1234.json"

	serialized := FormatInstallerConfig(cfg)
	for _, want := range []string{
		"K3S_PAIR_BUNDLE_PATH='/run/eluvixos/k3s-pair-1234.json'",
		"K3S_PAIR_SERVER='10.10.20.1:2966'",
	} {
		if !strings.Contains(serialized, want) {
			t.Errorf("expected %s in serialized config:\n%s", want, serialized)
		}
	}
}

func TestK3sPairHelpersTLSPinningAndBundleWrite(t *testing.T) {
	routeTable := strings.Join([]string{
		"Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT",
		"eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0",
		"eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0",
	}, "\n")
	if gw := parseDefaultGatewayFromProcNetRoute(strings.NewReader(routeTable)); gw != "192.168.1.1" {
		t.Fatalf("expected default gateway 192.168.1.1, got %q", gw)
	}

	if _, _, err := normalizePairServerTarget("http://192.168.1.1:3000"); err == nil {
		t.Fatal("expected http:// server target to be rejected")
	}
	if h, p, err := normalizePairServerTarget("https://10.10.20.1:2966/foo"); err != nil || h != "10.10.20.1" || p != "2966" {
		t.Fatalf("unexpected normalizePairServerTarget result: host=%q port=%q err=%v", h, p, err)
	}
	if h, p, err := normalizePairServerTarget("[fd00::1]:443"); err != nil || h != "fd00::1" || p != "443" {
		t.Fatalf("unexpected IPv6 normalizePairServerTarget result: host=%q port=%q err=%v", h, p, err)
	}

	if code, err := normalizePairingCode6("482917"); err != nil || code != "482-917" {
		t.Fatalf("expected 482-917, got %q (err=%v)", code, err)
	}
	if _, err := normalizePairingCode6("12-ab"); err == nil {
		t.Fatal("expected invalid pairing code to be rejected")
	}

	var gotReq k3sPairRedeemRequest
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/k3s/pair/redeem" || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&gotReq)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"sessionId":"k3s-pair-test",
			"role":"agent",
			"serverUrl":"https://10.10.20.1:6443",
			"joinToken":"K10token::server:1234",
			"k3sBinarySha256":"b19216803650b567bf980888dec39035edaf664339c55bc4462f7a003edbef83",
			"binaryTicket":"ticket-abc",
			"enableServiceLb":true,
			"nodeLabels":["node-role.kubernetes.io/storage=storage"],
			"clusterCidrs":["10.42.0.0/16","10.43.0.0/16"]
		}`))
	}))
	defer srv.Close()

	resolvedAddr, leafCert, shaHex, sas, err := probeK3sPairServerTLS(srv.URL)
	if err != nil {
		t.Fatalf("probeK3sPairServerTLS failed: %v", err)
	}
	wantSum := sha256.Sum256(srv.Certificate().Raw)
	wantHex := hex.EncodeToString(wantSum[:])
	if shaHex != wantHex {
		t.Fatalf("expected SHA-256 %s, got %s", wantHex, shaHex)
	}
	wantSAS := strings.ToUpper(wantHex[:4]) + "-" + strings.ToUpper(wantHex[4:8])
	if sas != wantSAS || len(sas) != 9 {
		t.Fatalf("expected 8-char SAS %s, got %q", wantSAS, sas)
	}

	client := buildPinnedTLSClient(leafCert)
	rawJSON, parsed, err := redeemK3sPairCode(client, "https://"+resolvedAddr, k3sPairRedeemRequest{
		Code:                  "482-917",
		ObservedTlsCertSha256: shaHex,
		Hostname:              "storage-01",
		NodeIp:                "10.10.20.55",
		Arch:                  "amd64",
		HasZfsPool:            true,
	})
	if err != nil {
		t.Fatalf("redeemK3sPairCode failed: %v", err)
	}
	if gotReq.Code != "482-917" || gotReq.ObservedTlsCertSha256 != shaHex || !gotReq.HasZfsPool {
		t.Fatalf("unexpected redeem payload sent to server: %+v", gotReq)
	}
	if parsed.Role != "agent" || parsed.ServerUrl != "https://10.10.20.1:6443" || parsed.JoinToken != "K10token::server:1234" {
		t.Fatalf("unexpected parsed redeem response: %+v", parsed)
	}

	// Verify pinned client rejects a different TLS certificate (anti-MITM).
	impostor := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer impostor.Close()
	if _, _, err := redeemK3sPairCode(client, impostor.URL, k3sPairRedeemRequest{Code: "482-917"}); err == nil {
		t.Fatal("expected pinned TLS client to reject impostor certificate")
	}

	// Verify mode-0600 bundle file contains pairServer and observedTlsCertSha256 metadata.
	tmpDir := t.TempDir()
	bundlePath, err := writeK3sPairBundleFile(tmpDir, rawJSON, resolvedAddr, shaHex)
	if err != nil {
		t.Fatalf("writeK3sPairBundleFile failed: %v", err)
	}
	info, err := os.Stat(bundlePath)
	if err != nil {
		t.Fatalf("stat bundle failed: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("expected bundle mode 0600, got %o", info.Mode().Perm())
	}
	bundleData, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatalf("read bundle failed: %v", err)
	}
	var bundleMap map[string]any
	if err := json.Unmarshal(bundleData, &bundleMap); err != nil {
		t.Fatalf("unmarshal bundle failed: %v", err)
	}
	if bundleMap["pairServer"] != resolvedAddr || bundleMap["observedTlsCertSha256"] != shaHex {
		t.Fatalf("bundle missing pairServer or observedTlsCertSha256: %+v", bundleMap)
	}
}

func TestEdgeUkiDiskFilterLayoutsAndPairingStream(t *testing.T) {
	// 512 MiB disk is filtered out for normal editions, accepted for edge-uki
	disks := []DiskDevice{
		{Name: "vda", Path: "/dev/vda", SizeMB: 1024},
		{Name: "vdb", Path: "/dev/vdb", SizeMB: 512},
	}
	if got := FilterCandidateDisks(disks); len(got) != 0 {
		t.Fatalf("expected standard FilterCandidateDisks to filter < 2048 MiB, got %d", len(got))
	}
	if got := FilterCandidateDisksForEdition(disks, "edge-uki"); len(got) != 2 {
		t.Fatalf("expected edge-uki FilterCandidateDisksForEdition to keep >= 512 MiB disks, got %d", len(got))
	}

	compactCfg := InstallerConfig{Edition: "edge-uki", InstallMode: "uki-compact", UkiSku: "sku-vm-virtio", UkiSourceMode: "network"}
	if err := ValidatePartitionLayoutFit(512, compactCfg); err != nil {
		t.Fatalf("compact layout should fit 512 MiB: %v", err)
	}
	compactLayout := ComputePartitionLayout(2048, compactCfg)
	if compactLayout.EfiMB != 512 || compactLayout.DataMB != 1520 {
		t.Fatalf("unexpected uki-compact layout: %+v", compactLayout)
	}

	dualCfg := InstallerConfig{Edition: "edge-uki", InstallMode: "uki-dual-esp", UkiSku: "sku-vm-virtio", UkiSourceMode: "local", UkiSourcePath: "/dev/sdb1:/custom.efi"}
	if err := ValidatePartitionLayoutFit(512, dualCfg); err == nil {
		t.Fatal("expected uki-dual-esp to fail on 512 MiB disk (< 1024 MiB)")
	}
	if err := ValidatePartitionLayoutFit(2048, dualCfg); err != nil {
		t.Fatalf("uki-dual-esp should fit 2048 MiB: %v", err)
	}
	dualLayout := ComputePartitionLayout(2048, dualCfg)
	if dualLayout.EfiMB != 512 || dualLayout.SlotBMB != 512 || dualLayout.DataMB != 1008 {
		t.Fatalf("unexpected uki-dual-esp layout: %+v", dualLayout)
	}

	serialized := FormatInstallerConfig(dualCfg)
	for _, want := range []string{"INSTALL_EDITION='edge-uki'", "INSTALL_MODE='uki-dual-esp'", "UKI_SOURCE_MODE='local'", "UKI_SOURCE_PATH='/dev/sdb1:/custom.efi'"} {
		if !strings.Contains(serialized, want) {
			t.Fatalf("expected %s in FormatInstallerConfig output:\n%s", want, serialized)
		}
	}

	// Test 6-digit UKI pairing redemption + binary streaming with PE MZ & SHA-256 verification
	mockEfi := append([]byte{'M', 'Z'}, bytes.Repeat([]byte{'A'}, 128)...)
	efiSum := sha256.Sum256(mockEfi)
	efiSha := hex.EncodeToString(efiSum[:])

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/fleet/pair/redeem":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"sessionId":"fp-1","nodeId":"suzuki","edgeRole":"primary","skuProfile":"sku-vm-virtio","hubUrl":"wss://10.80.0.10:2966/ws/satellite","ztpToken":"ztp_abc","ukiBinaryAvailable":true,"ukiBinaryTicket":"tkt-999","ukiSha256":"` + efiSha + `","ukiFilename":"custom.efi","officialReleaseUrl":"https://github.com/Eluvixos/eluvixos/releases/download/v0.19.5/axonwall-edge-sku-vm-virtio.efi"}`))
		case "/api/v1/fleet/pair/uki":
			if r.Header.Get("Authorization") != "Bearer tkt-999" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("X-Axonwall-UKI-SHA256", efiSha)
			_, _ = w.Write(mockEfi)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "https://")
	_, leafCert, shaHex, _, err := probeK3sPairServerTLS(addr)
	if err != nil {
		t.Fatalf("probeK3sPairServerTLS: %v", err)
	}
	client := buildPinnedTLSClient(leafCert)
	_, parsed, err := redeemFleetUkiPairCode(client, srv.URL, k3sPairRedeemRequest{
		Code:                  "123-456",
		ObservedTlsCertSha256: shaHex,
		Hostname:              "suzuki",
	})
	if err != nil || parsed.NodeID != "suzuki" || !parsed.UkiBinaryAvailable {
		t.Fatalf("redeemFleetUkiPairCode failed: parsed=%+v err=%v", parsed, err)
	}
	stagedPath, gotSha, err := streamFleetUkiBinary(client, srv.URL, parsed.UkiBinaryTicket, parsed.UkiSha256, t.TempDir())
	if err != nil || gotSha != efiSha {
		t.Fatalf("streamFleetUkiBinary failed: path=%q sha=%q err=%v", stagedPath, gotSha, err)
	}
}
