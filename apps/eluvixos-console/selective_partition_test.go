package main

import (
	"strings"
	"testing"
)

// triximo-like layout: Windows ESP/MSR/NTFS/WinRE + pre-created axon_* targets.
func selectiveTestExisting() []ExistingPartition {
	return []ExistingPartition{
		{Path: "/dev/sdb1", SizeMB: 100, PartType: "c12a7328-f81f-11d2-ba4b-00a0c93ec93b", FSType: "vfat", Label: "SYSTEM"},
		{Path: "/dev/sdb2", SizeMB: 16, PartType: "e3c9e316-0b5c-4db8-817d-f92df00215ae"},
		{Path: "/dev/sdb3", SizeMB: 356 * 1024, PartType: "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7", FSType: "ntfs", Label: "Windows"},
		{Path: "/dev/sdb4", SizeMB: 886, PartType: "de94bba4-06d1-4d40-a16a-bfd50179d6ac", FSType: "ntfs"},
		{Path: "/dev/sdb13", SizeMB: 8192, FSType: "ext4", Label: "axon_root_a"},
		{Path: "/dev/sdb14", SizeMB: 8192, FSType: "ext4", Label: "axon_root_b"},
		{Path: "/dev/sdb15", SizeMB: 32768, Label: "axon_data"},
		{Path: "/dev/sdb16", SizeMB: 65536, Label: "axon_zfs_1"},
	}
}

func selectiveTestPlan() SelectivePlan {
	return SelectivePlanFromLabels("/dev/sdb", "ab", SelectiveESPReuse, "/dev/sdb1", selectiveTestExisting())
}

func TestSelectivePlanFromLabelsValid(t *testing.T) {
	plan := selectiveTestPlan()
	if problems := ValidateSelectivePlan(plan); len(problems) != 0 {
		t.Fatalf("expected valid plan, got %v", problems)
	}
	got := SelectiveErasePaths(plan)
	want := []string{"/dev/sdb13", "/dev/sdb14", "/dev/sdb15", "/dev/sdb16"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("erase paths = %v, want %v", got, want)
	}
}

func TestSelectiveConfirmPhraseExact(t *testing.T) {
	plan := selectiveTestPlan()
	phrase := SelectiveConfirmPhrase(plan)
	if phrase != "ERASE /dev/sdb13 /dev/sdb14 /dev/sdb15 /dev/sdb16" {
		t.Fatalf("phrase = %q", phrase)
	}
	if !SelectiveConfirmMatches(plan, phrase) {
		t.Fatal("exact phrase must match")
	}
	for _, bad := range []string{"yes", "ERASE /dev/sdb13", phrase + " /dev/sdb3", strings.ToLower(phrase)} {
		if SelectiveConfirmMatches(plan, bad) {
			t.Fatalf("phrase %q must not match", bad)
		}
	}
}

func TestSelectiveRefusesProtectedAndMounted(t *testing.T) {
	existing := selectiveTestExisting()
	existing[2].Mountpoints = []string{"/mnt/windows"}
	cases := []struct {
		name   string
		target SelectiveTarget
		want   string
	}{
		{"windows ntfs as data", SelectiveTarget{SelectiveRoleData, "/dev/sdb3"}, "protected filesystem"},
		{"msr as data", SelectiveTarget{SelectiveRoleData, "/dev/sdb2"}, "Microsoft Reserved"},
		{"winre as data", SelectiveTarget{SelectiveRoleData, "/dev/sdb4"}, "Windows Recovery"},
		{"esp reuse as data", SelectiveTarget{SelectiveRoleData, "/dev/sdb1"}, "reused ESP"},
		{"whole disk", SelectiveTarget{SelectiveRoleData, "/dev/sdb"}, "whole disk"},
		{"other disk partition", SelectiveTarget{SelectiveRoleData, "/dev/sda2"}, "not a partition of"},
		{"missing partition", SelectiveTarget{SelectiveRoleData, "/dev/sdb99"}, "not found"},
	}
	for _, tc := range cases {
		plan := selectiveTestPlan()
		plan.Existing = existing
		plan.Targets = append(plan.Targets[:2], tc.target) // root_a, root_b, bad data
		problems := ValidateSelectivePlan(plan)
		if !strings.Contains(strings.Join(problems, "; "), tc.want) {
			t.Errorf("%s: problems %v do not contain %q", tc.name, problems, tc.want)
		}
	}
	// Mounted axon target is refused even though labeled.
	plan := selectiveTestPlan()
	plan.Existing = selectiveTestExisting()
	plan.Existing[4].Mountpoints = []string{"/"}
	if problems := ValidateSelectivePlan(plan); !strings.Contains(strings.Join(problems, ";"), "mounted") {
		t.Fatalf("mounted target not refused: %v", problems)
	}
}

func TestSelectiveRefusesUnlabeledAndZfsMember(t *testing.T) {
	plan := selectiveTestPlan()
	plan.Existing = selectiveTestExisting()
	plan.Existing[6].Label = "jellyfin"
	plan.Existing[6].FSType = "xfs"
	if problems := ValidateSelectivePlan(plan); !strings.Contains(strings.Join(problems, ";"), "not labeled") {
		t.Fatalf("unlabeled target not refused: %v", problems)
	}
	plan.AllowUnlabeled = true
	if problems := ValidateSelectivePlan(plan); len(problems) != 0 {
		t.Fatalf("AllowUnlabeled should permit xfs target: %v", problems)
	}
	// Existing ZFS pool member as data is refused even with override.
	plan.Existing[6].FSType = "zfs_member"
	plan.Existing[6].Label = "nixmirror"
	if problems := ValidateSelectivePlan(plan); !strings.Contains(strings.Join(problems, ";"), "ZFS pool member") {
		t.Fatalf("zfs member not refused: %v", problems)
	}
}

func TestSelectiveModeRequirementsAndSizes(t *testing.T) {
	plan := selectiveTestPlan()
	plan.Targets = plan.Targets[:1] // only root_a
	problems := strings.Join(ValidateSelectivePlan(plan), ";")
	if !strings.Contains(problems, "requires a root_b") || !strings.Contains(problems, "requires a data") {
		t.Fatalf("missing-role problems absent: %s", problems)
	}
	plan = selectiveTestPlan()
	plan.Existing = selectiveTestExisting()
	plan.Existing[4].SizeMB = 512
	if problems := ValidateSelectivePlan(plan); !strings.Contains(strings.Join(problems, ";"), "minimum is 2048") {
		t.Fatalf("undersized root not refused: %v", problems)
	}
	plan = SelectivePlanFromLabels("/dev/sdb", "zbm", SelectiveESPReuse, "/dev/sdb1", selectiveTestExisting())
	if problems := ValidateSelectivePlan(plan); len(problems) != 0 {
		t.Fatalf("zbm plan with zfs target should validate: %v", problems)
	}
}

func TestSelectiveESPCreateRequiresAxonLabel(t *testing.T) {
	existing := append(selectiveTestExisting(),
		ExistingPartition{Path: "/dev/sdb17", SizeMB: 512, PartType: "c12a7328-f81f-11d2-ba4b-00a0c93ec93b", FSType: "vfat", Label: "AXON_EFI"})
	plan := SelectivePlanFromLabels("/dev/sdb", "ab", SelectiveESPCreate, "", existing)
	if plan.ESPPartition != "/dev/sdb17" {
		t.Fatalf("ESPPartition = %q", plan.ESPPartition)
	}
	if problems := ValidateSelectivePlan(plan); len(problems) != 0 {
		t.Fatalf("create plan should validate: %v", problems)
	}
	// Pointing create at the Windows ESP must be refused.
	plan.ESPPartition = "/dev/sdb1"
	for i, tg := range plan.Targets {
		if tg.Role == SelectiveRoleESP {
			plan.Targets[i].Path = "/dev/sdb1"
		}
	}
	if problems := ValidateSelectivePlan(plan); !strings.Contains(strings.Join(problems, ";"), "AXON_EFI") {
		t.Fatalf("formatting Windows ESP not refused: %v", problems)
	}
}

func TestRenderSelectivePlanDryRun(t *testing.T) {
	out := RenderSelectivePlan(selectiveTestPlan())
	for _, want := range []string{
		"ERASE (format) only:", "/dev/sdb13", "PRESERVE untouched:", "/dev/sdb3",
		"Windows", "ESP reused", "ERASE /dev/sdb13 /dev/sdb14 /dev/sdb15 /dev/sdb16",
		"no --removable",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("dry-run output missing %q:\n%s", want, out)
		}
	}
	eraseSection := out[strings.Index(out, "ERASE (format) only:"):strings.Index(out, "PRESERVE untouched:")]
	if strings.Contains(eraseSection, "/dev/sdb3 ") || strings.Contains(eraseSection, "/dev/sdb1 ") {
		t.Fatalf("preserve partitions leaked into erase section:\n%s", eraseSection)
	}
}

func TestFormatInstallerConfigSelective(t *testing.T) {
	cfg := DefaultInstallerConfig()
	cfg.SystemDisks = []string{"/dev/sdb"}
	cfg.SelectivePartitions = true
	cfg.SelectiveESPMode = "reuse"
	cfg.SelectiveESPPartition = "/dev/sdb1"
	cfg.SelectiveTargets = []SelectiveTarget{
		{SelectiveRoleRootA, "/dev/sdb13"}, {SelectiveRoleRootB, "/dev/sdb14"},
		{SelectiveRoleData, "/dev/sdb15"},
	}
	cfg.SelectiveConfirm = "ERASE /dev/sdb13 /dev/sdb14 /dev/sdb15"
	out := FormatInstallerConfig(cfg)
	for _, want := range []string{
		"SELECTIVE_PARTITIONS=1", "KEEP_PARTITIONS=1",
		"TARGET_ROOT_A_PARTITION='/dev/sdb13'", "TARGET_DATA_PARTITION='/dev/sdb15'",
		"ESP_PARTITION='/dev/sdb1'", "ESP_MODE='reuse'",
		"SELECTIVE_CONFIRM='ERASE /dev/sdb13 /dev/sdb14 /dev/sdb15'",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("config missing %q:\n%s", want, out)
		}
	}
	cfg.SelectivePartitions = false
	if out := FormatInstallerConfig(cfg); strings.Contains(out, "SELECTIVE_PARTITIONS=1") {
		t.Fatalf("non-selective config must not enable selective mode:\n%s", out)
	}
}
